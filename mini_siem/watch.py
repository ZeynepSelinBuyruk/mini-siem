"""Canlı izleme: loglara eklenen satırları okur, yeni uyarıları bildirir."""

import os
import time
from collections import deque
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path

from .models import Alert, Event
from .parsers import PARSERS, is_gzip
from .rules import Settings, run_rules

POLL_SECONDS = 1.0
# Bellek sınırsız büyümesin diye yalnızca son olaylar tutulur.
KEEP_SECONDS = 60 * 60
KEEP_EVENTS = 50_000


class LogTail:
    """Bir log dosyasını `tail -F` gibi takip eder.

    İlk `poll` dosyanın tamamını, sonrakiler yalnızca eklenen satırları okur.
    """

    def __init__(self, path: str | Path, source: str, year: int | None = None):
        self.path, self.source, self.year = path, source, year
        self._partial = b""
        self._handle = open(path, "rb")
        if is_gzip(self._handle):
            self._handle.close()
            raise OSError(f"{path}: sıkıştırılmış dosya canlı izlenemez, --follow olmadan okuyun")

    def poll(self) -> list[Event]:
        # Dosya yerinde boşaltıldıysa (copytruncate) baştan başlarız.
        if os.fstat(self._handle.fileno()).st_size < self._handle.tell():
            self._handle.seek(0)
            self._partial = b""
        data = self._partial + self._handle.read()
        if self._rotated():
            # Eski dosyada kalan son satırları okuduktan sonra yenisine geçeriz.
            data += self._handle.read()
            if data and not data.endswith(b"\n"):
                data += b"\n"
            self._handle.close()
            self._handle = open(self.path, "rb")
            data += self._handle.read()
        # Sonu henüz yazılmamış satır, tamamlanana kadar bekletilir.
        *lines, self._partial = data.split(b"\n")
        events: list[Event] = []
        for line in lines:
            text = line.decode("utf-8", errors="replace").rstrip("\r")
            events.extend(PARSERS[self.source](text, self.year))
        return events

    def _rotated(self) -> bool:
        """logrotate aynı adla yeni bir dosya açtı mı?"""
        try:
            return not os.path.samestat(os.stat(self.path), os.fstat(self._handle.fileno()))
        except FileNotFoundError:
            return False  # Eski dosya taşındı, yenisi henüz açılmadı.

    def close(self) -> None:
        self._handle.close()


class Watcher:
    """Son olayları tutar ve her uyarıyı bir kez bildirir."""

    def __init__(self, settings: Settings = Settings()) -> None:
        self._settings = settings
        # Olayın log saati değil, okunduğu an saklanır: logların saat dilimleri
        # farklı olabilir ve biri diğerinin olaylarını erkenden düşürmemeli.
        self._recent: deque[tuple[float, Event]] = deque(maxlen=KEEP_EVENTS)
        self._reported: dict[tuple, datetime] = {}
        # Son durum (olaylar, uyarılar). Panel bunu başka bir thread'den okur; bu yüzden
        # listeler yerinde değiştirilmez, ikisi birlikte yenisiyle değiştirilir.
        self.latest: tuple[list[Event], list[Alert]] = ([], [])

    def feed(self, events: list[Event], now: float | None = None) -> list[Alert]:
        """Yeni olayları ekler, daha önce bildirilmemiş uyarıları döndürür."""
        if not events:
            return []
        now = time.monotonic() if now is None else now
        while self._recent and now - self._recent[0][0] > KEEP_SECONDS:
            self._recent.popleft()
        self._recent.extend((now, event) for event in events)

        kept = [event for _, event in self._recent]
        alerts = run_rules(kept, self._settings)
        self.latest = (kept, alerts)

        fresh: list[Alert] = []
        current: dict[tuple, datetime] = {}
        for alert in alerts:
            # Dağıtık saldırıda en çok deneyen IP zamanla değişebilir, hesap değişmez.
            target = alert.evidence["user"] if alert.rule == "ssh_distributed_brute_force" else alert.ip
            key = (alert.rule, target, alert.evidence.get("attack"), alert.evidence.get("file_type"))
            last = current.get(key, self._reported.get(key))
            # Bildirilen saldırı bitmeden başlayan uyarı, onun devamıdır.
            if last is None or alert.first_seen > last:
                fresh.append(alert)
            current[key] = alert.last_seen if last is None else max(last, alert.last_seen)
        self._reported = current
        return fresh


def follow(tails: list[LogTail], watcher: Watcher) -> Iterator[Alert]:
    """Dosyaları sürekli yoklar ve yeni uyarıları geldikçe verir."""
    while True:
        yield from watcher.feed([event for tail in tails for event in tail.poll()])
        time.sleep(POLL_SECONDS)
