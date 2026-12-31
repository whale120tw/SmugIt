"""Shared result type produced by the oracle, the H2 module and CVE plugins."""
from __future__ import annotations

from dataclasses import dataclass, field

# severity ordering for sorting / exit codes
SEVERITY_RANK = {"vuln": 4, "suspicious": 3, "info": 2, "safe": 1, "error": 0}


@dataclass
class Finding:
    title: str
    cls: str
    severity: str  # vuln | suspicious | info | safe | error
    confidence: str  # confirmed | likely | possible | n/a
    detail: str = ""
    evidence: dict = field(default_factory=dict)
    cve: str | None = None
    probe: str | None = None
    needs_sticky: bool = False
    mutation_key: str | None = None
    # True only when exploitation was PROVEN (a --match/flag hit, or a dedicated
    # exploit mode succeeded) - shown as [VULN]. A confirmed desync with no such
    # proof stays severity "vuln" for all logic but is shown as [DESN] (desync).
    exploited: bool = False

    @property
    def rank(self) -> int:
        return SEVERITY_RANK.get(self.severity, 0)
