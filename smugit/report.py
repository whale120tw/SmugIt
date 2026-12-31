"""Human- and machine-readable reporting."""
from __future__ import annotations

import json
import sys

from .engine import RunResult
from .results import Finding

_COLORS = {
    "vuln": "\x1b[1;31m",       # bold red
    "desn": "\x1b[1;35m",        # bold magenta (desync confirmed, impact unproven)
    "suspicious": "\x1b[1;33m",  # bold yellow
    "info": "\x1b[36m",          # cyan
    "safe": "\x1b[32m",          # green
    "error": "\x1b[35m",         # magenta
}
_RESET = "\x1b[0m"
_BADGE = {"vuln": "VULN", "desn": "DESN", "suspicious": "SUSP", "info": "INFO",
          "safe": "SAFE", "error": "ERR "}
SEV_ORDER = {"vuln": 5, "desn": 4, "suspicious": 3, "info": 2, "safe": 1, "error": 0}


def _c(text: str, sev: str, color: bool) -> str:
    if not color:
        return text
    return f"{_COLORS.get(sev, '')}{text}{_RESET}"


def format_line(f, color: bool) -> str:
    """One-line summary of a single finding (used for live output). Always shows
    the technique's internal shorthand: the class (e.g. CL.TE / H2.CL) and, when
    a specific mutation drove it, its key (e.g. te.nospace / le.bare_lf)."""
    # A confirmed desync is severity "vuln" for all logic, but we only badge it
    # [VULN] when exploitation was PROVEN (--match/flag hit or an exploit mode);
    # otherwise it is [DESN] = desync confirmed, impact not yet proven.
    disp = (("vuln" if getattr(f, "exploited", False) else "desn")
            if f.severity == "vuln" else f.severity)
    badge = _c(f"[{_BADGE.get(disp, '?')}]", disp, color)
    cve = f" {f.cve}" if f.cve else ""
    conf = f" <{f.confidence}>" if f.confidence != "n/a" else ""
    sticky = " (sticky)" if f.needs_sticky else ""
    key = f"  {{{f.mutation_key}}}" if getattr(f, "mutation_key", None) else ""
    return f"{badge} {f.cls:<10}{cve}{conf}{sticky}  {f.title}{key}"


def render_text(res: RunResult, *, color: bool = True, verbose: bool = False,
                show_safe: bool = False, out=sys.stdout) -> None:
    from collections import OrderedDict
    w = out.write
    w(f"\n== smugit report ==  target: {res.target}  level: {res.level}\n")
    if res.server.banner:
        banner = ", ".join(f"{k}: {v}" for k, v in res.server.banner.items())
        w(f"   server: {banner}\n")
    if res.server.products:
        prods = ", ".join(f"{p}{('/' + v) if v else ''}"
                          for p, v in res.server.products.items())
        w(f"   products: {prods}\n")
    w(f"   probes run: {res.probes_run}\n\n")

    counts = {}
    for f in res.findings:
        # split confirmed desyncs into DESN (desync) vs VULN (exploitation proven)
        k = ("vuln" if getattr(f, "exploited", False) else "desn") \
            if f.severity == "vuln" else f.severity
        counts[k] = counts.get(k, 0) + 1

    # Group findings of the same severity/class/cve/base-title; collapse the
    # per-mutation variants into one line with a count.
    groups: "OrderedDict[tuple, dict]" = OrderedDict()
    for f in res.findings:
        if f.severity == "safe" and not show_safe:
            continue
        base = f.title.split(" [", 1)[0]
        gkey = (f.severity, f.cls, f.cve, base)
        g = groups.setdefault(gkey, {"count": 0, "muts": [], "f": f,
                                     "exploited": False})
        g["count"] += 1
        g["exploited"] = g["exploited"] or getattr(f, "exploited", False)
        label = (f.title.split(" [", 1)[1].rstrip("]") if " [" in f.title else None)
        g["muts"].append((label, getattr(f, "mutation_key", None)))

    for (sev, cls, cve, base), g in groups.items():
        f = g["f"]
        # A confirmed desync is severity "vuln" for all logic, but is badged [VULN]
        # only when exploitation was PROVEN (--match/flag or an exploit mode);
        # otherwise [DESN] - identical to the live line and the summary counts.
        disp = (("vuln" if g["exploited"] else "desn") if sev == "vuln" else sev)
        badge = _c(f"[{_BADGE.get(disp, '?')}]", disp, color)
        cve_s = f" {cve}" if cve else ""
        sticky = " (sticky)" if f.needs_sticky else ""
        conf = f" <{f.confidence}>" if f.confidence != "n/a" else ""
        mult = f"  x{g['count']}" if g["count"] > 1 else ""
        # Single finding with a key but no label-group: show the shorthand inline.
        inline_key = ""
        if g["count"] == 1 and getattr(f, "mutation_key", None) and " [" not in f.title:
            inline_key = f"  {{{f.mutation_key}}}"
        w(f"{badge} {cls:<10}{cve_s}{conf}{sticky}  {base}{mult}{inline_key}\n")
        if f.detail:
            w(f"        {f.detail}\n")
        # List each variant as "label (key)" so every tested scheme shows its
        # internal abbreviation.
        shown = []
        for label, mk in g["muts"]:
            if label and mk:
                shown.append(f"{label} ({mk})")
            elif label:
                shown.append(label)
            elif mk:
                shown.append(mk)
        shown = [s for i, s in enumerate(shown) if s and s not in shown[:i]]
        if shown and (g["count"] > 1 or shown[0] not in (base, "")):
            more = f" (+{len(shown) - 12} more)" if len(shown) > 12 else ""
            w(f"        variants: {', '.join(shown[:12])}{more}\n")
        if verbose and f.evidence:
            w(f"        evidence: {json.dumps(f.evidence, default=str)}\n")

    if not groups:
        w("   no notable findings (use --show-safe to list everything)\n")

    w("\n   summary: ")
    w("  ".join(f"{_c(_BADGE.get(k).strip(), k, color)}={v}"
              for k, v in sorted(counts.items(),
                                 key=lambda kv: -SEV_ORDER.get(kv[0], 0))))
    w("\n   legend: DESN = desync CONFIRMED (the next request on the socket was "
      "polluted; the named direction is the one that works) - impact not yet "
      "proven;  VULN = exploitation PROVEN (a --match/flag hit, or an exploit mode "
      "like --coerce succeeded);  SUSP = suggestive only, not proof\n")


def render_json(res: RunResult, out=sys.stdout) -> None:
    doc = {
        "target": str(res.target),
        "level": res.level,
        "server": {"banner": res.server.banner, "products": res.server.products},
        "probes_run": res.probes_run,
        "findings": [
            {
                "title": f.title, "class": f.cls, "severity": f.severity,
                "confidence": f.confidence, "detail": f.detail, "cve": f.cve,
                "needs_sticky": f.needs_sticky, "mutation_key": f.mutation_key,
                "evidence": f.evidence,
            }
            for f in res.findings
        ],
    }
    json.dump(doc, out, indent=2, default=str)
    out.write("\n")


_SMUG_SEP = "-" * 72


def _split_raw(raw: bytes) -> tuple[bytes, bytes]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    return head, body if sep else b""


def _preview(data: bytes, limit: int) -> str:
    shown = data[:limit]
    text = shown.decode("latin-1", "replace")
    if len(data) > limit:
        text += f"\n... (+{len(data) - limit} more bytes)"
    return text


def _resp_meta(ex) -> str:
    r = ex.response
    if r is None and ex.h2 is None:
        return f"no response ({ex.error})" if ex.error else "no response"
    if ex.h2 is not None:
        h = ex.h2
        bits = [f"status {h.status}"] if h.status is not None else ["no status"]
        if h.reset:
            bits.append("RST")
        if h.terminated:
            bits.append("GOAWAY")
        if h.timed_out:
            bits.append("TIMED-OUT")
        bits.append(f"{len(h.body)} B")
        bits.append(f"{h.elapsed:.2f}s")
        return ", ".join(bits)
    bits = [f"status {r.status}"] if r.status is not None else ["no status"]
    if r.timed_out:
        bits.append("TIMED-OUT")
    if r.closed:
        bits.append("closed")
    bits.append(f"{len(r.raw)} B")
    bits.append(f"{r.elapsed:.2f}s")
    return ", ".join(bits)


def render_smug(res, *, color: bool = True, verbose: bool = False,
                body_limit: int = 800, out=sys.stdout) -> None:
    """Human-readable output for a single `smug` attempt, including the raw
    response(s) that came back."""
    w = out.write
    w(f"\n== smugit smug ==  target: {res.target}  technique: {res.technique}"
      f"  ({res.kind})\n")
    if res.server.banner:
        banner = ", ".join(f"{k}: {v}" for k, v in res.server.banner.items())
        w(f"   server: {banner}\n")
    if res.canary:
        w(f"   canary: {res.canary}\n")
    w("\n")

    f = res.finding
    w(format_line(f, color) + "\n")
    if f.detail:
        w(f"        {f.detail}\n")
    if verbose and f.evidence:
        w(f"        evidence: {json.dumps(f.evidence, default=str)}\n")

    # Everything else found this run (other confirmed desyncs from the sweep, plus
    # H2-downgrade and CVE findings) - so a thorough `smug` surfaces all vectors,
    # not just the one whose raw response is shown below.
    extra = getattr(res, "extra", None) or []
    shown = [x for x in extra if x.severity in ("vuln", "suspicious")]
    if shown:
        w(f"\n   additional findings this run (H2 / CVE / other desyncs): "
          f"{len(shown)}\n")
        for x in shown:
            w("     " + format_line(x, color) + "\n")
            if x.detail:
                w(f"         {x.detail}\n")

    if not res.exchanges:
        w("\n   (no exchange captured)\n")
        return

    # With -v show the whole conversation (requests included). By default show the
    # delivered-content responses - every "smuggled response (...)" and "poll (...)"
    # exchange - so a suspected WAF-bypass / smuggled page is never hidden (and a
    # following coerce does not bury it). Fall back to the last exchange.
    canary = (res.canary or "").encode()
    if verbose:
        to_show = res.exchanges
    else:
        to_show = [e for e in res.exchanges if e.response is not None
                   and (e.label.startswith("smuggled response")
                        or e.label.startswith("poll"))] or res.exchanges[-1:]
    w("\n")
    for ex in to_show:
        if verbose:
            w(f"{_SMUG_SEP}\n>>> {ex.label} request ({len(ex.request)} B)\n{_SMUG_SEP}\n")
            w(_preview(ex.request, 2048) + "\n\n")
        hit = ""
        if ex.response is not None and canary and canary in ex.response.raw:
            hit = _c("  [CANARY REFLECTED]", "vuln", color)
        elif ex.h2 is not None and canary and canary in ex.h2.body:
            hit = _c("  [CANARY REFLECTED]", "vuln", color)
        w(f"{_SMUG_SEP}\n<<< {ex.label} response  ({_resp_meta(ex)}){hit}\n{_SMUG_SEP}\n")
        if ex.h2 is not None:
            for n, v in ex.h2.headers:
                w(f"{n}: {v}\n")
            if ex.h2.body:
                w("\n" + _preview(ex.h2.body, body_limit) + "\n")
        elif ex.response is not None:
            head, body = _split_raw(ex.response.raw)
            w(_preview(head, 2048) + "\n")
            if body:
                w("\n" + _preview(body, body_limit) + "\n")
        elif ex.error:
            w(f"(error: {ex.error})\n")
        w("\n")

    if not verbose:
        w("   (use -v to see the full conversation, or -o FILE to dump raw bytes)\n")


def capture_header_bytes(target, technique: str, kind: str, listen_time: float) -> bytes:
    import time as _t
    return (f"# smugit capture log\n# target: {target}\n"
            f"# technique: {technique}  mode: {kind}\n"
            f"# started: {_t.strftime('%Y-%m-%d %H:%M:%S %z')}  "
            f"listen_time: {listen_time:.0f}s\n"
            f"# each record below is one captured (anomalous) response.\n").encode()


def capture_record_bytes(ex) -> bytes:
    """One captured exchange, for streaming into the output file as it arrives."""
    import time as _t
    out = bytearray()
    out += (f"\n===== [{_t.strftime('%H:%M:%S')}] {ex.label} "
            f"({_resp_meta(ex)}) =====\n").encode()
    if ex.leaks:
        out += ("# leaked: " + " | ".join(ex.leaks) + "\n").encode()
    if ex.response is not None:
        out += ex.response.raw
    elif ex.error:
        out += f"(error: {ex.error})".encode()
    out += b"\n"
    return bytes(out)


def capture_live_line(ex, color: bool) -> str:
    """One-line live notice for a capture (stderr)."""
    badge = _c("[CAPTURE]", "vuln", color)
    leak = ("  " + _c(" | ".join(ex.leaks[:3]), "vuln", color)) if ex.leaks else ""
    return f"{badge} {ex.label}  ({_resp_meta(ex)}){leak}"


def render_capture(res, outfile: str, *, color: bool = True, out=sys.stdout) -> None:
    w = out.write
    f = res.finding
    w(f"\n== smugit capture ==  target: {res.target}  technique: {res.technique}\n")
    if res.server.banner:
        banner = ", ".join(f"{k}: {v}" for k, v in res.server.banner.items())
        w(f"   server: {banner}\n")
    w(f"   rounds: {res.attempts}   captures: {len(res.exchanges)}\n")
    w("\n" + format_line(f, color) + "\n")
    if f.detail:
        w(f"        {f.detail}\n")
    leaks = f.evidence.get("leaks") or []
    if leaks:
        w("\n   leaked secrets / foreign requests:\n")
        for s in leaks[:40]:
            w(f"     - {s}\n")
    w(f"\n   full capture log: {outfile}\n")


def dump_raw(res) -> bytes:
    """The complete raw HTTP conversation as bytes, for --output."""
    out = bytearray()
    out += (f"# smugit smug raw conversation\n"
            f"# target: {res.target}\n# technique: {res.technique} ({res.kind})\n"
            f"# canary: {res.canary}\n"
            f"# verdict: {res.finding.severity} <{res.finding.confidence}> "
            f"{res.finding.detail}\n\n").encode()
    for ex in res.exchanges:
        out += (f"###### [{ex.label}] request ######\n").encode()
        out += ex.request
        if not ex.request.endswith(b"\n"):
            out += b"\n"
        meta = _resp_meta(ex)
        out += (f"\n###### [{ex.label}] response ({meta}) ######\n").encode()
        if ex.h2 is not None:
            for n, v in ex.h2.headers:
                out += f"{n}: {v}\n".encode()
            out += b"\n" + ex.h2.body
        elif ex.response is not None:
            out += ex.response.raw
        elif ex.error:
            out += f"(error: {ex.error})".encode()
        out += b"\n\n"
    return bytes(out)


def render_smug_json(res, out=sys.stdout) -> None:
    def ex_doc(ex):
        d = {"label": ex.label,
             "request": ex.request.decode("latin-1", "replace"),
             "error": ex.error}
        if ex.h2 is not None:
            d["response"] = {"kind": "h2", "summary": ex.h2.summary(),
                             "headers": ex.h2.headers,
                             "body": ex.h2.body.decode("latin-1", "replace")}
        elif ex.response is not None:
            r = ex.response
            d["response"] = {"kind": "h1", "status": r.status,
                             "timed_out": r.timed_out, "closed": r.closed,
                             "elapsed": round(r.elapsed, 3),
                             "raw": r.raw.decode("latin-1", "replace")}
        else:
            d["response"] = None
        return d

    f = res.finding
    doc = {
        "target": str(res.target), "technique": res.technique, "kind": res.kind,
        "canary": res.canary,
        "server": {"banner": res.server.banner, "products": res.server.products},
        "finding": {"title": f.title, "class": f.cls, "severity": f.severity,
                    "confidence": f.confidence, "detail": f.detail,
                    "evidence": f.evidence},
        "exchanges": [ex_doc(e) for e in res.exchanges],
    }
    json.dump(doc, out, indent=2, default=str)
    out.write("\n")


def exit_code(res: RunResult) -> int:
    for f in res.findings:
        if f.severity == "vuln":
            return 2
    for f in res.findings:
        if f.severity == "suspicious":
            return 1
    return 0
