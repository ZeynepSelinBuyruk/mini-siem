"""Projenin ortak veri tipleri: Event (olay) ve Alert (uyarı)."""

from dataclasses import dataclass, field
from datetime import datetime

# Önem dereceleri, en ciddiden en hafife.
SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class Event:
    """Bir log satırının ayrıştırılmış hali.

    Farklı log biçimleri aynı tipe çevrilir; böylece kurallar satırın
    hangi dosyadan geldiğini bilmek zorunda kalmaz.
    """

    time: datetime
    source: str  # "ssh", "web", "firewall" veya "nginx_error"
    kind: str  # "login_failed", "login_ok", "request", "blocked"
    ip: str
    details: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Alert:
    """Bir kuralın ürettiği uyarı."""

    rule: str
    severity: str
    ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    message: str
    evidence: dict = field(default_factory=dict)

    @property
    def ips(self) -> list[str]:
        """Uyarıdaki bütün IP'ler. Dağıtık saldırılarda birden çok olur."""
        return self.evidence.get("ips", [self.ip])

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "ip": self.ip,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "count": self.count,
            "message": self.message,
            "evidence": self.evidence,
        }
