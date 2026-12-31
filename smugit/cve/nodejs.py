"""Node.js / llhttp request-smuggling plugins (mutation-linked)."""
from __future__ import annotations

from ..fingerprint import CVEPlugin, register

register(CVEPlugin(
    cve="CVE-2022-32213",
    product="node",
    title="llhttp flawed Transfer-Encoding parsing",
    affected="Node < 14.20.0 / 16.16.0 / 18.5.0 (llhttp < 6.0.7 / 2.1.5)",
    references=["https://github.com/advisories/GHSA-5689-v88g-g6rv"],
    mutation_keys=("te.comma_identity", "te.identity_comma", "te.trailing_junk"),
))

register(CVEPlugin(
    cve="CVE-2022-32214",
    product="node",
    title="llhttp improper header separator / obs-fold handling",
    affected="Node < 14.20.1 / 16.17.1 / 18.9.1",
    references=["https://nvd.nist.gov/vuln/detail/CVE-2022-32214"],
    mutation_keys=("te.obs_fold", "te.space_before_colon"),
))

register(CVEPlugin(
    cve="CVE-2022-32215",
    product="node",
    title="llhttp mishandles multi-line Transfer-Encoding",
    affected="Node < 14.20.1 / 16.17.1 / 18.9.1 (llhttp < 2.1.5)",
    references=["https://nvd.nist.gov/vuln/detail/CVE-2022-32215"],
    mutation_keys=("te.obs_fold",),
))
