"""Paneldeki zaman çizelgesi için uyarıların yerini hesaplar."""

from collections import defaultdict
from datetime import datetime

from .models import SEVERITIES, Alert

MAX_ROWS = 8


def build_timeline(alerts: list[Alert]) -> dict | None:
    """Her IP için bir satır, her uyarı için soldan yüzde olarak başlangıç ve bitiş döndürür.

    Uyarı yoksa veya hepsi aynı anda olduysa çizilecek bir süre yoktur, None döner.
    """
    if not alerts:
        return None
    start = min(a.first_seen for a in alerts)
    end = max(a.last_seen for a in alerts)
    if start == end:
        return None

    def percent(moment: datetime) -> float:
        return round(100 * (moment - start) / (end - start), 2)

    by_ip: dict[str, list[Alert]] = defaultdict(list)
    for alert in alerts:
        by_ip[alert.ip].append(alert)

    def importance(ip: str) -> tuple:
        return min(SEVERITIES.index(a.severity) for a in by_ip[ip]), -len(by_ip[ip])

    ips = sorted(by_ip, key=importance)
    rows = []
    for ip in ips[:MAX_ROWS]:
        # En ciddi uyarı en son çizilir ki üst üste binince görünen o olsun.
        ordered = sorted(by_ip[ip], key=lambda a: SEVERITIES.index(a.severity), reverse=True)
        rows.append((ip, [(a, percent(a.first_seen), percent(a.last_seen)) for a in ordered]))
    return {"start": start, "middle": start + (end - start) / 2, "end": end, "rows": rows, "hidden": len(ips) - len(rows)}
