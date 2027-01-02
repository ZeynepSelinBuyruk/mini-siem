"""Tespit kuralları.

Her kural olay listesini ve eşikleri alır, uyarı listesi döndürür. Yeni kural eklemek
için bir fonksiyon yazıp dosyanın sonundaki RULES listesine eklemek yeterli.

Eşikler öğretici varsayılanlardır. Gerçek bir ortamda, o ortamın normal
trafiğine bakılarak ayarlanmaları gerekir.
"""

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass
from datetime import timedelta
from urllib.parse import unquote, unquote_plus

from .models import SEVERITIES, Alert, Event


@dataclass(frozen=True)
class Settings:
    """Kuralların eşikleri. `_seconds` ile bitenler zaman penceresinin genişliğidir."""

    brute_force_failures: int = 5
    brute_force_seconds: int = 120
    # Şifre denemelerinden sonra bu süre içinde gelen başarılı giriş şüpheli sayılır.
    compromise_seconds: int = 600
    distributed_ips: int = 10
    distributed_seconds: int = 600
    port_scan_ports: int = 10
    port_scan_seconds: int = 60
    request_flood_count: int = 100
    request_flood_seconds: int = 60
    not_found_paths: int = 15
    not_found_seconds: int = 60
    disabled_rules: tuple[str, ...] = ()


ATTACK_PATTERNS = {
    # UNION ile SELECT arasında yalnızca boşluk veya /* yorum */ olabilir; aksi halde
    # "/union-listesi/select" gibi masum adresler de yakalanırdı.
    "SQL injection": re.compile(
        r"\bunion(?:\s|/\*.*?\*/)+(?:all(?:\s|/\*.*?\*/)+)?select\b"
        r"|'\s*or\s+'?\d+'?\s*=\s*'?\d+"
        r"|\bsleep\(\d+\)",
        re.I,
    ),
    "Path traversal": re.compile(r"\.\./|\.\.\\|/etc/passwd", re.I),
    "XSS": re.compile(r"<script\b|\bonerror\s*=|javascript:", re.I),
    # Kabukta yeni komut başlatan bir işaretin hemen ardından bilinen bir komut gelmeli.
    # Sondaki koşul ";id=5" gibi sıradan parametreleri dışarıda bırakır.
    "Komut enjeksiyonu": re.compile(
        r"(?:[;|`\n]|&&|\$\()\s*(?:cat|curl|id|ls|nc|ping|powershell|uname|wget|whoami|(?:/bin/)?(?:ba)?sh)(?![\w=-])",
        re.I,
    ),
    # CVE-2021-44228. "${lower:j}ndi" gibi yazımlar kelimeyi gizlemek için kullanılır.
    "Log4Shell": re.compile(r"\$\{(?:jndi:|lower:|upper:|env:|::-)", re.I),
}

# Web'den asla indirilememesi gereken dosyalar. ".env.example" gibi şablonlar gizli bilgi taşımaz.
SENSITIVE_FILES = {
    "ayar dosyası (.env)": re.compile(r"/\.env(?:\.(?!example$|sample$|template$|dist$)[\w.-]+)?$", re.I),
    "Git deposu (.git)": re.compile(r"/\.git/.", re.I),
    "anahtar veya parola dosyası": re.compile(
        r"/\.aws/credentials$|/id_(?:rsa|ecdsa|ed25519)$|/\.htpasswd$|/wp-config\.php(?:~|\.\w+)$", re.I
    ),
    "veritabanı yedeği": re.compile(r"\.sql(?:\.(?:gz|zip|bz2|xz))?$", re.I),
}

# Kendini User-Agent başlığında açıkça tanıtan tarama araçları. curl veya
# python-requests gibi genel amaçlı istemciler masum işlerde de kullanıldığı için yok.
SCANNER_AGENTS = {
    "ffuf": re.compile(r"\bfuzz faster u fool\b", re.I),  # ffuf kendini böyle tanıtır.
    **{
        name: re.compile(rf"\b{name}\b", re.I)
        for name in ("sqlmap", "nikto", "nmap", "gobuster", "feroxbuster", "dirbuster", "wfuzz", "wpscan", "nuclei",
                     "masscan", "zgrab")
    },
}


def _by_ip(events: Iterable[Event]) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        groups[event.ip].append(event)
    return groups


def find_bursts(
    events: list[Event],
    window: timedelta,
    threshold: int,
    distinct: Callable[[Event], Hashable] | None = None,
) -> list[list[Event]]:
    """Kayan zaman penceresiyle yoğunlaşmaları bulur.

    Zamana göre sıralı olayların üzerinde `window` genişliğinde bir pencere
    kaydırır. Penceredeki olay sayısı (`distinct` verildiyse farklı değer
    sayısı) `threshold` değerine ulaşırsa o olaylar bir "burst" olur. Üst üste
    binen pencereler birleştirilir: süren tek saldırı yüzlerce değil, tek
    uyarı üretir.
    """
    ranges: list[list[int]] = []
    seen: Counter = Counter()
    start = 0
    for end, event in enumerate(events):
        seen[distinct(event) if distinct else end] += 1
        while event.time - events[start].time > window:
            key = distinct(events[start]) if distinct else start
            seen[key] -= 1
            if not seen[key]:
                del seen[key]
            start += 1
        if len(seen) >= threshold:
            if ranges and start <= ranges[-1][1]:
                ranges[-1][1] = end
            else:
                ranges.append([start, end])
    return [events[first : last + 1] for first, last in ranges]


def _alert(rule: str, severity: str, burst: list[Event], message: str, evidence: dict) -> Alert:
    return Alert(rule, severity, burst[0].ip, burst[0].time, burst[-1].time, len(burst), message, evidence)


def ssh_brute_force(events: list[Event], settings: Settings) -> list[Alert]:
    """Aynı IP kısa sürede çok sayıda başarısız SSH girişi yapıyor."""
    alerts = []
    window = timedelta(seconds=settings.brute_force_seconds)
    for ip_events in _by_ip(e for e in events if e.source == "ssh").values():
        failures = [e for e in ip_events if e.kind == "login_failed"]
        for burst in find_bursts(failures, window, settings.brute_force_failures):
            users = sorted({e.details["user"] for e in burst})
            alerts.append(
                _alert(
                    "ssh_brute_force",
                    "high",
                    burst,
                    f"{len(burst)} başarısız SSH girişi, {len(users)} farklı kullanıcı adı",
                    {"users": users[:10]},
                )
            )
    return alerts


def ssh_distributed_brute_force(events: list[Event], settings: Settings) -> list[Alert]:
    """Çok sayıda IP aynı hesabı deniyor; her biri tek başına eşiğin altında kalabilir."""
    by_user: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source == "ssh" and event.kind == "login_failed":
            by_user[event.details["user"]].append(event)

    alerts = []
    window = timedelta(seconds=settings.distributed_seconds)
    for user, failures in by_user.items():
        for burst in find_bursts(failures, window, settings.distributed_ips, lambda e: e.ip):
            attempts = Counter(e.ip for e in burst)
            alerts.append(
                Alert(
                    "ssh_distributed_brute_force",
                    "high",
                    attempts.most_common(1)[0][0],  # Tabloda en çok deneyen IP görünür.
                    burst[0].time,
                    burst[-1].time,
                    len(burst),
                    f"'{user}' hesabına {len(attempts)} farklı IP'den {len(burst)} başarısız SSH girişi",
                    {"user": user, "ips": sorted(attempts)},
                )
            )
    return alerts


def ssh_login_after_brute_force(events: list[Event], settings: Settings) -> list[Alert]:
    """Şifre denemelerinin ardından aynı IP giriş yapmayı başarıyor."""
    alerts = []
    window = timedelta(seconds=settings.brute_force_seconds)
    for ip_events in _by_ip(e for e in events if e.source == "ssh").values():
        failures = [e for e in ip_events if e.kind == "login_failed"]
        logins = [e for e in ip_events if e.kind == "login_ok"]
        for burst in find_bursts(failures, window, settings.brute_force_failures):
            # Eşiğin aşıldığı andan sonraki ilk başarılı giriş.
            suspicious_from = burst[settings.brute_force_failures - 1].time
            deadline = burst[-1].time + timedelta(seconds=settings.compromise_seconds)
            login = next((e for e in logins if suspicious_from <= e.time <= deadline), None)
            if login:
                user = login.details["user"]
                alerts.append(
                    Alert(
                        "ssh_login_after_brute_force",
                        "critical",
                        login.ip,
                        burst[0].time,
                        login.time,
                        len(burst) + 1,
                        f"Şifre denemelerinden sonra '{user}' hesabına giriş yapıldı",
                        {"user": user, "failed_attempts": len(burst)},
                    )
                )
    return alerts


def ssh_login_after_distributed_brute_force(events: list[Event], settings: Settings) -> list[Alert]:
    """Dağıtık saldırıya katılan IP'lerden biri hedefteki hesaba girmeyi başarıyor.

    O IP az deneme yaptığı için `ssh_login_after_brute_force` bunu göremez.
    """
    failures: dict[str, list[Event]] = defaultdict(list)
    logins: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.source == "ssh":
            (logins if event.kind == "login_ok" else failures)[event.details["user"]].append(event)

    alerts = []
    window = timedelta(seconds=settings.distributed_seconds)
    for user, user_failures in failures.items():
        for burst in find_bursts(user_failures, window, settings.distributed_ips, lambda e: e.ip):
            first_failure: dict[str, Event] = {}
            for event in burst:
                first_failure.setdefault(event.ip, event)
            # Yeterince farklı IP'nin görüldüğü, yani eşiğin aşıldığı an.
            suspicious_from = list(first_failure.values())[settings.distributed_ips - 1].time
            deadline = burst[-1].time + timedelta(seconds=settings.compromise_seconds)
            reported = set()
            for login in logins[user]:
                # Saldırıya hiç katılmamış bir IP, hesabın gerçek sahibi olabilir.
                if login.ip in reported or login.ip not in first_failure:
                    continue
                if max(suspicious_from, first_failure[login.ip].time) <= login.time <= deadline:
                    reported.add(login.ip)
                    alerts.append(
                        Alert(
                            "ssh_login_after_distributed_brute_force",
                            "critical",
                            login.ip,
                            burst[0].time,
                            login.time,
                            len(burst) + 1,
                            f"{len(first_failure)} IP'li dağıtık saldırıdan sonra '{user}' hesabına giriş yapıldı",
                            {"user": user, "failed_attempts": len(burst), "attacking_ips": sorted(first_failure)[:20]},
                        )
                    )
    return alerts


def http_brute_force(events: list[Event], settings: Settings) -> list[Alert]:
    """Aynı IP parola korumalı bir web sayfasında çok sayıda yanlış parola deniyor."""
    alerts = []
    window = timedelta(seconds=settings.brute_force_seconds)
    for ip_events in _by_ip(e for e in events if e.source == "nginx_error").values():
        for burst in find_bursts(ip_events, window, settings.brute_force_failures):
            users = sorted({e.details["user"] for e in burst})
            alerts.append(
                _alert(
                    "http_brute_force",
                    "high",
                    burst,
                    f"{len(burst)} yanlış web parolası, {len(users)} farklı kullanıcı adı",
                    {"users": users[:10]},
                )
            )
    return alerts


def port_scan(events: list[Event], settings: Settings) -> list[Alert]:
    """Aynı IP kısa sürede çok sayıda farklı porta bağlanmayı deniyor."""
    alerts = []
    window = timedelta(seconds=settings.port_scan_seconds)
    for ip_events in _by_ip(e for e in events if e.source == "firewall").values():
        for burst in find_bursts(ip_events, window, settings.port_scan_ports, lambda e: e.details["port"]):
            ports = sorted({e.details["port"] for e in burst})
            alerts.append(
                _alert("port_scan", "medium", burst, f"{len(ports)} farklı port denendi", {"ports": ports[:20]})
            )
    return alerts


def request_flood(events: list[Event], settings: Settings) -> list[Alert]:
    """Aynı IP kısa sürede çok fazla web isteği gönderiyor."""
    alerts = []
    window = timedelta(seconds=settings.request_flood_seconds)
    for ip_events in _by_ip(e for e in events if e.source == "web").values():
        for burst in find_bursts(ip_events, window, settings.request_flood_count):
            top_paths = Counter(e.details["path"] for e in burst).most_common(3)
            alerts.append(
                _alert("request_flood", "medium", burst, f"{len(burst)} yoğun web isteği", {"top_paths": top_paths})
            )
    return alerts


def web_path_scan(events: list[Event], settings: Settings) -> list[Alert]:
    """Aynı IP var olmayan çok sayıda farklı sayfa arıyor (404)."""
    alerts = []
    window = timedelta(seconds=settings.not_found_seconds)
    missing = (e for e in events if e.source == "web" and e.details["status"] == 404)
    for ip_events in _by_ip(missing).values():
        for burst in find_bursts(ip_events, window, settings.not_found_paths, lambda e: e.details["path"]):
            paths = sorted({e.details["path"] for e in burst})
            alerts.append(
                _alert("web_path_scan", "low", burst, f"{len(paths)} farklı sayfa arandı (404)", {"paths": paths[:10]})
            )
    return alerts


def web_attack_pattern(events: list[Event], settings: Settings) -> list[Alert]:
    """İstek adresinde veya User-Agent başlığında bilinen bir saldırı kalıbı var."""
    hits: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        if event.source != "web":
            continue
        # Saldırganlar kalıbı gizlemek için adresi bir veya iki kez kodlayabilir.
        path = unquote_plus(unquote_plus(event.details["path"]))
        for name, pattern in ATTACK_PATTERNS.items():
            # Tarayıcılar User-Agent içinde zaten ";" kullanır, komut kalıbı orada yanıltır.
            in_agent = name != "Komut enjeksiyonu" and pattern.search(event.details["agent"])
            if in_agent or pattern.search(path):
                hits[event.ip, name].append(event)
    return [
        _alert(
            "web_attack_pattern",
            "high",
            matched,
            f"{len(matched)} istekte {name} kalıbı",
            {
                "attack": name,
                "paths": [e.details["path"] for e in matched[:5]],
                "agents": sorted({e.details["agent"] for e in matched})[:5],
            },
        )
        for (_, name), matched in hits.items()
    ]


def web_sensitive_file(events: list[Event], settings: Settings) -> list[Alert]:
    """Gizli kalması gereken bir dosya istendi ve sunucu onu gerçekten verdi."""
    hits: dict[tuple[str, str], list[Event]] = defaultdict(list)
    for event in events:
        # 404 veya 403 yalnızca denemedir; 200 ve 206 (parça parça indirme) sızıntıdır.
        if event.source != "web" or event.details["status"] not in (200, 206):
            continue
        path = unquote(event.details["path"].partition("?")[0])
        for name, pattern in SENSITIVE_FILES.items():
            if pattern.search(path):
                hits[event.ip, name].append(event)
                break
    return [
        _alert(
            "web_sensitive_file",
            "high",
            matched,
            f"Sunucu hassas dosya verdi: {name}",
            {"file_type": name, "paths": sorted({e.details["path"] for e in matched})[:10]},
        )
        for (_, name), matched in hits.items()
    ]


def web_scanner_agent(events: list[Event], settings: Settings) -> list[Alert]:
    """İstek, bilinen bir tarama aracının User-Agent'ıyla geliyor."""
    hits: dict[str, list[Event]] = defaultdict(list)
    tools: dict[str, set[str]] = defaultdict(set)
    for event in events:
        if event.source != "web":
            continue
        for name, pattern in SCANNER_AGENTS.items():
            if pattern.search(event.details["agent"]):
                hits[event.ip].append(event)
                tools[event.ip].add(name)
                break
    return [
        _alert(
            "web_scanner_agent",
            "low",
            matched,
            f"{len(matched)} istekte tarama aracı: {', '.join(sorted(tools[ip]))}",
            {"tools": sorted(tools[ip]), "agents": sorted({e.details["agent"] for e in matched})[:5]},
        )
        for ip, matched in hits.items()
    ]


RULES = [
    ssh_login_after_brute_force,
    ssh_login_after_distributed_brute_force,
    ssh_brute_force,
    ssh_distributed_brute_force,
    http_brute_force,
    web_attack_pattern,
    web_sensitive_file,
    port_scan,
    request_flood,
    web_path_scan,
    web_scanner_agent,
]


def run_rules(events: Iterable[Event], settings: Settings = Settings()) -> list[Alert]:
    """Bütün kuralları çalıştırır; en ciddi uyarı en başta döner."""
    ordered = sorted(events, key=lambda e: e.time)
    active = [rule for rule in RULES if rule.__name__ not in settings.disabled_rules]
    alerts = [alert for rule in active for alert in rule(ordered, settings)]
    return sorted(alerts, key=lambda a: (SEVERITIES.index(a.severity), a.first_seen))
