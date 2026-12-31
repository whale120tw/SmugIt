"""Server fingerprinting + CVE plugin registry (level 3).

Two kinds of CVE plugin:
  - mutation-linked : the generic level-2 mutation sweep already desyncs the
                      target; if a hit uses one of the plugin's `mutation_keys`
                      and the server banner matches `product`, we attribute the
                      finding to the CVE.
  - probe           : a dedicated PoC (`run`) that sends its own crafted request
                      (often sticky / HTTP-2) and judges the result.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable

from .core import RequestSpec, Target, send_once
from .results import Finding

# --------------------------------------------------------------------------- #
# Server identification
# --------------------------------------------------------------------------- #
_PRODUCT_RE = re.compile(r"([A-Za-z][A-Za-z0-9_+-]*)/(\d+(?:\.\d+){0,3})")
_BANNER_HEADERS = ("server", "via", "x-powered-by", "x-varnish",
                   "x-served-by", "x-cache")


@dataclass
class ServerInfo:
    products: dict[str, str | None] = field(default_factory=dict)
    banner: dict[str, str] = field(default_factory=dict)

    def has(self, product: str) -> bool:
        return any(product.lower() in p for p in self.products)

    def version_of(self, product: str) -> str | None:
        for p, v in self.products.items():
            if product.lower() in p:
                return v
        return None


def identify_server(target: Target, cfg) -> ServerInfo:
    info = ServerInfo()
    req = RequestSpec(method="GET", path=target.path,
                      host_header=target.host_header).build()
    try:
        r = send_once(target, req, timeout=cfg.timeout, verify=cfg.verify)
    except Exception:
        return info
    for name in _BANNER_HEADERS:
        v = r.header(name)
        if v:
            info.banner[name] = v
            for m in _PRODUCT_RE.finditer(v):
                info.products[m.group(1).lower()] = m.group(2)
            # products named without a version token (e.g. "Server: waitress")
            low = v.lower()
            for kw in ("varnish", "waitress", "gunicorn", "nginx", "apache",
                       "werkzeug", "jetty", "puma", "envoy", "haproxy", "vinyl"):
                if kw in low:
                    info.products.setdefault(kw, None)
    # x-varnish header strongly implies varnish even without banner text
    if "x-varnish" in info.banner:
        info.products.setdefault("varnish", None)
    return info


# --------------------------------------------------------------------------- #
# Version helper
# --------------------------------------------------------------------------- #
def version_tuple(v: str | None):
    if not v:
        return None
    try:
        return tuple(int(x) for x in re.findall(r"\d+", v)[:4])
    except ValueError:
        return None


def lt(v: str | None, ref: str) -> bool:
    """True if detected version v < ref. Unknown version -> True (be inclusive)."""
    vt = version_tuple(v)
    if vt is None:
        return True
    rt = tuple(int(x) for x in ref.split("."))
    return vt < rt


# --------------------------------------------------------------------------- #
# Plugin model + registry
# --------------------------------------------------------------------------- #
@dataclass
class CVEPlugin:
    cve: str
    product: str
    title: str
    affected: str
    references: list[str] = field(default_factory=list)
    needs_sticky: bool = False
    mutation_keys: tuple[str, ...] = ()
    # probe(target, ctx, cfg, baseline) -> Finding | None
    probe: Callable | None = None
    # version_affected(detected_version) -> bool
    version_affected: Callable[[str | None], bool] | None = None
    requires_h2: bool = False
    # True if this CVE is in the BACK-END (so the visible Server banner is the
    # vulnerable product itself). Such a probe is banner-gated even for a 'vuln'
    # result, because a GENERIC two-hop desync can reflect the canary too - we only
    # credit the CVE when the stack is plausibly that product (banner match) or the
    # banner is hidden. FRONT CVEs (proxies, whose banner is the backend's) are NOT
    # gated this way - they stay ungated so a hidden front is still detected.
    targets_backend: bool = False


REGISTRY: list[CVEPlugin] = []


def register(plugin: CVEPlugin) -> CVEPlugin:
    REGISTRY.append(plugin)
    return plugin


_LOADED = False


def load_plugins() -> None:
    global _LOADED
    if _LOADED:
        return
    from . import cve  # noqa: F401  (import side-effects populate REGISTRY)
    _LOADED = True


# --------------------------------------------------------------------------- #
# Running CVE checks
# --------------------------------------------------------------------------- #
def _product_matches(plugin: CVEPlugin, server: ServerInfo) -> bool:
    if plugin.product == "*":
        return True
    if server.has(plugin.product):
        return True
    # The banner named a product/was present but it is NOT this product -> do not
    # attribute this CVE (a "Google Frontend" / "nginx" / "cloudflare" server is
    # not gunicorn/go/node/…; attributing anyway is a false positive).
    if server.banner:
        return False
    # Truly hidden banner (no Server/Via/… at all): can't tell - stay inclusive.
    return True


def _version_ok(plugin: CVEPlugin, server: ServerInfo) -> bool:
    if plugin.version_affected is None:
        return True
    return plugin.version_affected(server.version_of(plugin.product))


def attribute_mutations(h1_findings: list[Finding], server: ServerInfo) -> list[Finding]:
    """Annotate generic desync hits with a CVE when the mutation + banner match."""
    out: list[Finding] = []
    load_plugins()
    hit_keys = {f.mutation_key for f in h1_findings
                if f.severity in ("vuln", "suspicious") and f.mutation_key}
    for plugin in REGISTRY:
        if not plugin.mutation_keys:
            continue
        overlap = hit_keys.intersection(plugin.mutation_keys)
        if overlap and _product_matches(plugin, server) and _version_ok(plugin, server):
            out.append(Finding(
                title=f"{plugin.cve} - {plugin.title}", cls="CVE",
                severity="vuln", confidence="likely",
                detail=f"desync via mutation(s) {sorted(overlap)} matches "
                       f"{plugin.product} ({plugin.affected})",
                evidence={"mutations": sorted(overlap),
                          "banner": server.banner,
                          "references": plugin.references},
                cve=plugin.cve, needs_sticky=plugin.needs_sticky,
            ))
    return out


def run_probe_plugins(target: Target, ctx, cfg, baseline: float,
                      server: ServerInfo, level: int,
                      h2_ok: bool) -> list[Finding]:
    out: list[Finding] = []
    load_plugins()
    for plugin in REGISTRY:
        if plugin.probe is None:
            continue
        if plugin.requires_h2 and not h2_ok:
            continue
        # Probe plugins are concrete, self-validating PoCs. Run them regardless
        # of the banner: reverse proxies (haproxy, etc.) are usually invisible in
        # the Server header, so product/version are hints, not a gate. (Mutation
        # attribution stays gated in attribute_mutations because it is inferential.)
        try:
            f = plugin.probe(target, ctx, cfg, baseline)
        except Exception as e:  # noqa: BLE001
            f = Finding(f"{plugin.cve} - {plugin.title}", "CVE", "error", "n/a",
                        detail=f"probe raised: {e}", cve=plugin.cve)
        if f is not None:
            f.cve = plugin.cve
            if plugin.references:
                f.evidence.setdefault("references", plugin.references)
            # Precision gate: a CVE PoC is only *labelled* when it POSITIVELY
            # confirms (vuln). A bare 'suspicious' anomaly (e.g. the victim
            # dropped after a malformed request) is indistinguishable from
            # ordinary malformed-request handling, so attributing it to THIS
            # specific CVE is a false positive - unless the banner actually names
            # the product. (A real vuln still stands; generic desync noise is
            # already reported by the main engine, not as a named CVE.)
            if f.severity == "suspicious" and not server.has(plugin.product):
                continue
            # BACK-END CVEs: the vulnerable product's banner is the one we see, so a
            # 'vuln' is only credited when the banner matches (or is truly hidden).
            # A present banner naming a DIFFERENT product means a generic desync
            # reflected the canary on a non-<product> stack -> drop (cross-FP).
            if (plugin.targets_backend and f.severity in ("vuln", "suspicious")
                    and server.banner and not server.has(plugin.product)):
                continue
            out.append(f)
    return out
