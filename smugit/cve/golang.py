"""Go net/http request-smuggling plugins (mutation-linked).

Go's net/http server usually sends no Server banner, so these attribute only
when the banner is hidden or explicitly Go.
"""
from __future__ import annotations

from ..fingerprint import CVEPlugin, register

register(CVEPlugin(
    cve="CVE-2019-16276",
    product="go",
    title="net/http accepts/normalizes a space before the header colon",
    affected="Go < 1.12.10 / 1.13.1",
    references=["https://go.googlesource.com/vulndb/+/refs/heads/master/data/reports/GO-2022-0212.yaml"],
    mutation_keys=("te.space_before_colon", "cl.space_before_colon"),
))

register(CVEPlugin(
    cve="CVE-2022-1705",
    product="go",
    title="net/http client accepts invalid Transfer-Encoding as chunked",
    affected="Go < 1.17.12 / 1.18.4",
    references=["https://nvd.nist.gov/vuln/detail/CVE-2022-1705"],
    mutation_keys=("te.comma_identity", "te.trailing_junk", "te.xprefix"),
))
