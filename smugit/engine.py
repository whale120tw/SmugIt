"""Orchestration: the `test` and `smug` flows."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from . import fingerprint as fp
from . import h2smuggle
from .advanced import build_advanced_probes
from .core import Target, rec_mark
from .oracle import (OracleConfig, early_read as oracle_early_read,
                     measure_baseline, run_probe, supports_sticky)
from .results import Finding
from .techniques import BuildCtx, Probe, _raw, build_h1_probes


@dataclass
class Options:
    target: str
    smuggle: str = "/"
    outer_method: str = "POST"
    outer_headers: list[tuple[str, str]] = field(default_factory=list)
    smuggle_method: str = "GET"
    smuggle_headers: list[tuple[str, str]] = field(default_factory=list)
    smuggle_body: bytes = b""
    inject_headers: list[tuple[str, str]] = field(default_factory=list)
    inject_content: bytes | None = None
    level: int = 1
    confirm: bool = False
    timeout: float = 5.0
    hang_timeout: float = 8.0
    gap: float = 4.0
    retries: int = 2
    verify: bool = False
    no_h2: bool = False
    only: set[str] | None = None
    cve: bool = True
    canary: str = "smugit"
    match: str | None = None       # user-supplied success/loot regex (no token hardcoded)
    workers: int = 1   # MUST default to 1: concurrent smuggling probes poison each
    #                    other's victims on the shared back-end connection state
    technique: str | None = None  # single technique for the `smug` command
    te_mutation: str | None = None  # pin a TE obfuscation (key/label); else sweep
    listen: bool = False          # smug capture/listen mode
    listen_time: float = 60.0     # how long to keep the desync armed (s)
    capture_length: int = 0       # >0 = oversized-CL request-capture; 0 = response-queue
    coerce: bool = False          # victim-coercion (force the admin) mode
    poll: str | None = None       # result page to poll in coerce mode
    interval: float = 1.0         # seconds between coercion smuggles
    payload_interval: float = 10.0  # seconds between payload (XSS/header-injection) re-sends
    read_back: str | None = None  # listen request-capture: page to read captured data
    cl0_scan: bool = False        # CL.0/H2.0 endpoint discovery
    reveal_rewrite: bool = False  # reveal front-end header rewriting
    reflect_param: str | None = None  # reflected body param for reveal-rewrite
    conn_state: bool = False      # connection-state probes (first-request routing/validation)
    deep: bool = False            # also sweep chunk-size / line-ending mutations
    stop_on_success: bool = False  # smug: stop the sweep at the first match (default: test all)
    record: str | None = None     # dir to dump the complete wire log (every req/resp)


@dataclass
class RunResult:
    target: Target
    level: int
    server: fp.ServerInfo
    findings: list[Finding] = field(default_factory=list)
    probes_run: int = 0


def _ctx(target: Target, opts: Options) -> BuildCtx:
    smug_path = opts.smuggle if opts.smuggle.startswith("/") else "/" + opts.smuggle
    smug_host = ""
    if "://" in opts.smuggle:
        u = Target.parse(opts.smuggle)
        smug_path = u.path
        smug_host = u.host_header
    return BuildCtx(
        target=target,
        outer_method=opts.outer_method,
        outer_headers=opts.outer_headers,
        smuggle_method=opts.smuggle_method,
        smuggle_path=smug_path,
        smuggle_headers=opts.smuggle_headers,
        smuggle_body=opts.smuggle_body,
        smuggle_host=smug_host,
        canary=opts.canary,
    )


def _config(opts: Options) -> OracleConfig:
    return OracleConfig(timeout=opts.timeout, hang_timeout=opts.hang_timeout,
                        gap=opts.gap, retries=opts.retries, verify=opts.verify)


def run_test(opts: Options, progress=None, on_finding=None) -> RunResult:
    target = Target.parse(opts.target)
    ctx = _ctx(target, opts)
    cfg = _config(opts)

    rec_mark(f"== RUN: test {target} (level {opts.level}) ==")
    server = fp.identify_server(target, cfg)
    baseline = measure_baseline(target, ctx, cfg)

    findings: list[Finding] = []

    def emit(f: Finding) -> Finding:
        """Record a finding and surface it live (as each test completes)."""
        findings.append(f)
        if on_finding is not None:
            try:
                on_finding(f)
            except Exception:  # noqa: BLE001
                pass
        return f

    h1_probes: list[Probe] = build_h1_probes(ctx, opts.level, opts.confirm, opts.only)
    h1_probes += build_advanced_probes(ctx, opts.level, opts.only)

    # Warm the keep-alive check once. The differential now PIPELINES the poison +
    # victim in a single write, so it still confirms on connection-locked /
    # HTTP-2-only fronts (no keep-alive); we no longer skip it there.
    if any(p.needs_sticky for p in h1_probes):
        supports_sticky(target, ctx, cfg)

    n = len(h1_probes)
    if opts.workers > 1 and len(h1_probes) > 1:
        # NOTE: parallel probing corrupts smuggling detection (concurrent probes
        # poison each other's back-end connection state). workers defaults to 1;
        # >1 is opt-in and unsafe - kept only for non-interfering probe sets.
        with ThreadPoolExecutor(max_workers=opts.workers) as ex:
            futs = [ex.submit(run_probe, target, ctx, p, cfg, baseline,
                              opts.match)
                    for p in h1_probes]
            for fut in as_completed(futs):      # surface results as they finish
                emit(fut.result())
    else:
        # Sequential (default). Early-stop per direction: once a class is confirmed
        # VULN, skip the rest of its obfuscation sweep - we already found the desync
        # and the exact mutation, so grinding the other 23 variants is wasted time.
        # Between probes, FLUSH the back-end pool: a smuggle can leave a response
        # queued on a pooled connection, and without draining it the NEXT probe's
        # victim would pick it up and false-confirm the wrong direction/mutation.
        from .core import send_once as _send1  # noqa: PLC0415
        flush_req = _raw("GET", ctx.path, ctx.host, [], b"")

        def _flush():
            # Drain a few pooled back-end connections so a response queued by the
            # probe's smuggle is consumed before the next probe runs.
            for _ in range(3):
                try:
                    _send1(target, flush_req, timeout=cfg.timeout, verify=cfg.verify)
                except Exception:  # noqa: BLE001
                    break

        # FULL sweep - run EVERY direction x obfuscation and report EVERY confirmed
        # one (no early-stop: a later mutation may expose a distinct working vector
        # we must not miss). FLUSH the pooled back-end connections BEFORE each probe
        # so every verdict reflects only THAT probe's own smuggle, never a response
        # queued by a previous probe (the residual-poisoning false positive).
        for p in h1_probes:
            _flush()
            emit(run_probe(target, ctx, p, cfg, baseline, match=opts.match))

    # (The standalone G1 early-read probes were removed: the differential reports a
    # definitive VULN/SAFE via positional confirmation, so a separate 'suspicious
    # early-read' finding was redundant noise and added latency.)

    h2_ok = h2smuggle.h2_available()
    if not opts.no_h2 and (opts.only is None or any(c.startswith("H2") for c in opts.only)):
        rec_mark("== SECTION: HTTP/2 downgrade probes ==")
        if progress:
            progress("HTTP/2 probes")
        smug_path = ctx.smuggle_path if ctx.smuggle_path not in (None, "/") else "/admin"
        for f in h2smuggle.run_h2_probes(target, target.path, cfg, opts.level,
                                         smuggle_path=smug_path, match=opts.match,
                                         canary=opts.canary):
            emit(f)
            n += 1

    if opts.cve and opts.level >= 3:
        rec_mark("== SECTION: CVE attribution + probes ==")
        if progress:
            progress("CVE attribution + probes")
        for f in fp.attribute_mutations(findings, server):
            emit(f)
        for f in fp.run_probe_plugins(target, ctx, cfg, baseline, server,
                                      opts.level, h2_ok):
            emit(f)

    rec_mark(f"== RUN COMPLETE: {len(findings)} finding(s), {n} probe(s) ==")
    findings.sort(key=lambda f: (-f.rank, f.cls))
    return RunResult(target=target, level=opts.level, server=server,
                     findings=findings, probes_run=n)
