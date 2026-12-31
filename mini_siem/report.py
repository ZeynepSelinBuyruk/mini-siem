"""Uyarıları terminal metnine ve JSON'a çevirir."""

import json
from collections import Counter
from collections.abc import Sized
from datetime import datetime, timezone

from .models import SEVERITIES, Alert

LABELS = {"critical": "KRİTİK", "high": "YÜKSEK", "medium": "ORTA", "low": "DÜŞÜK"}
_COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m", "low": "\033[36m"}
_RESET = "\033[0m"


def summarize(events: Sized, alerts: list[Alert]) -> dict:
    counts = Counter(alert.severity for alert in alerts)
    return {
        "events": len(events),
        "alerts": len(alerts),
        "suspicious_ips": len({ip for alert in alerts for ip in alert.ips}),
        "by_severity": {severity: counts[severity] for severity in SEVERITIES},
    }


def to_json(events: Sized, alerts: list[Alert]) -> str:
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "summary": summarize(events, alerts),
        "alerts": [alert.to_dict() for alert in alerts],
    }
    return json.dumps(report, ensure_ascii=False, indent=2)


def _printable(text: str) -> str:
    """Log'dan gelen kontrol karakterlerini etkisizleştirir.

    Saldırgan kullanıcı adına terminal komut dizileri koyup ekrandaki raporu
    bozabilir; bu yüzden yazdırılamayan her karakter '?' olur.
    """
    return "".join(char if char.isprintable() else "?" for char in text)


def alert_line(alert: Alert, color: bool = False) -> str:
    label = f"{LABELS[alert.severity]:<7}"
    if color:
        label = f"{_COLORS[alert.severity]}{label}{_RESET}"
    return f"{label} {alert.first_seen:%Y-%m-%d %H:%M:%S}  {alert.ip:<15}  {_printable(alert.message)}"


def to_text(events: Sized, alerts: list[Alert], color: bool = False) -> str:
    summary = summarize(events, alerts)
    lines = [
        f"{summary['events']} olay incelendi, {summary['alerts']} uyarı, "
        f"{summary['suspicious_ips']} şüpheli IP",
        "",
    ]
    if not alerts:
        lines.append("Uyarı yok.")
    for alert in alerts:
        lines.append(alert_line(alert, color))
    return "\n".join(lines)
