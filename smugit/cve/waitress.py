"""Waitress (Python WSGI) request-smuggling plugins (mutation-linked)."""
from __future__ import annotations

from ..fingerprint import CVEPlugin, lt, register

register(CVEPlugin(
    cve="CVE-2019-16785",
    product="waitress",
    title="pipelined request / Content-Length body splitting",
    affected="waitress < 1.4.0",
    references=["https://github.com/advisories/GHSA-m5ff-3wj3-8ph4"],
    mutation_keys=("cl.dup_diff",),
    version_affected=lambda v: lt(v, "1.4.0"),
))

register(CVEPlugin(
    cve="CVE-2019-16786",
    product="waitress",
    title="non-chunked Transfer-Encoding falls back to Content-Length",
    affected="waitress < 1.4.0",
    references=["https://github.com/advisories/GHSA-g2xc-35jw-c63p"],
    mutation_keys=("te.xprefix", "te.trailing_junk", "te.comma_identity"),
    version_affected=lambda v: lt(v, "1.4.0"),
))

register(CVEPlugin(
    cve="CVE-2019-16789",
    product="waitress",
    title="special whitespace in Transfer-Encoding parsed as chunked",
    affected="waitress < 1.4.0",
    references=["https://nvd.nist.gov/vuln/detail/CVE-2019-16789"],
    mutation_keys=("te.vtab", "te.formfeed", "te.tab_after_colon",
                   "te.space_before_colon"),
    version_affected=lambda v: lt(v, "1.4.0"),
))

register(CVEPlugin(
    cve="CVE-2022-24761",
    product="waitress",
    title="int() accepts +N / 0xNN in Content-Length / chunk size",
    affected="waitress < 2.1.2",
    references=["https://github.com/advisories/GHSA-4f7p-27jc-3c36"],
    mutation_keys=("cl.plus",),
    version_affected=lambda v: lt(v, "2.1.2"),
))
