"""Olayları zamana göre süzer: --since ve --until."""

import re
from datetime import datetime, timedelta, timezone

from .models import Event

_AGO = re.compile(r"(\d+)([mhd])")
_UNITS = {"m": "minutes", "h": "hours", "d": "days"}


def parse_moment(text: str, now: datetime | None = None) -> datetime:
    """Süreyi (24h) veya tarihi (2026-12-20T09:00) UTC ana çevirir.

    Süre, şu andan geriye sayılır. Saat dilimi yazmayan tarihler UTC kabul edilir.
    Çözülemeyen metin için ValueError fırlatır.
    """
    if ago := _AGO.fullmatch(text):
        now = now or datetime.now(timezone.utc)
        try:
            return now - timedelta(**{_UNITS[ago[2]]: int(ago[1])})
        except OverflowError:
            raise ValueError(f"süre çok uzun: {text}") from None
    moment = datetime.fromisoformat(text.replace("Z", "+00:00"))  # Python 3.10 "Z" kısaltmasını tanımaz.
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def in_period(events: list[Event], since: datetime | None, until: datetime | None) -> list[Event]:
    """Aralıktaki olayları döndürür; başlangıç anı dahil, bitiş anı hariçtir."""
    return [e for e in events if (since is None or e.time >= since) and (until is None or e.time < until)]
