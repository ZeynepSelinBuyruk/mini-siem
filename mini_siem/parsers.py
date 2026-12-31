"""Log satırlarını Event nesnelerine çeviren ayrıştırıcılar.

Her ayrıştırıcı tek satır alır ve bir Event listesi döndürür.
İlgilenmediği veya bozuk satırlar için boş liste döner, hata fırlatmaz.

Bütün zamanlar UTC'ye çevrilir. Saat dilimi yazmayan satırlar
(klasik syslog biçimi) UTC kabul edilir.
"""

import gzip
import re
import zlib
from datetime import datetime, timedelta, timezone
from io import BufferedReader, TextIOWrapper
from ipaddress import ip_address
from pathlib import Path

from .models import Event

# "Dec 20 10:15:01 sunucu ..." veya "2026-12-20T10:15:01.123456+03:00 sunucu ..."
_SYSLOG = re.compile(
    r"^(?P<time>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) \S+ (?P<rest>.*)$"
)
_SSHD = re.compile(r"^sshd(?:-session)?\[\d+\]: (?P<msg>.*)$")
_REPEATED = re.compile(r"^message repeated (?P<n>\d+) times: \[ (?P<msg>.*)\]$")

# Kullanıcı adını saldırgan seçer ve içine " from 1.2.3.4" yazabilir.
# Bu yüzden kullanıcı adı açgözlü (.*) eşleşir ve satır sonu ($) sabitlenir:
# IP olarak her zaman sshd'nin yazdığı son adres alınır.
_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?:invalid user )?(?P<user>.*)"
    r" from (?P<ip>\S+) port \d+(?: ssh2)?$"
)
_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>.*)"
    r" from (?P<ip>\S+) port \d+(?: ssh2)?(?:: .*)?$"
)

# Apache/Nginx "combined" biçimi (sondaki referer ve user-agent isteğe bağlı).
_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ .+? \[(?P<time>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)"'
    r' (?P<status>\d{3}) \S+(?: "(?:[^"\\]|\\.)*" "(?P<agent>(?:[^"\\]|\\.)*)")?'
)

_UFW = re.compile(r"\[UFW BLOCK\] .*?\bSRC=(?P<ip>\S+) .*?\bPROTO=(?P<proto>\S+) .*?\bDPT=(?P<port>\d+)")

# Nginx error.log: parola korumalı (auth_basic) sayfalardaki hatalı girişler.
# Kullanıcı adında ":" olamaz; bu yüzden içine sahte bir ", client: 1.2.3.4" yazılamaz.
_NGINX_AUTH = re.compile(
    r"^(?P<time>\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[error\] \d+#\d+: \*\d+ "
    r'user "(?P<user>[^:]*)"(?:: password mismatch| was not found in "[^"]*"), client: (?P<ip>[^,\s]+),'
)

# "message repeated" satırındaki sayı da dışarıdan gelir; makul bir üst sınır koyarız.
_MAX_REPEAT = 1000


def _valid_ip(text: str) -> str | None:
    try:
        return str(ip_address(text))
    except ValueError:
        return None


def _to_utc(moment: datetime) -> datetime:
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _syslog_time(text: str, year: int | None) -> datetime | None:
    """Syslog zamanını çözer.

    Klasik biçimde yıl yazmaz. Yıl verilmediyse bu yıl denenir; sonuç
    gelecekte kalıyorsa (ocakta okunan aralık logu gibi) geçen yıl alınır.
    """
    try:
        if text[0].isdigit():
            # Python 3.10 yalnızca 6 haneli kesir okur ve "Z" kısaltmasını tanımaz.
            text = re.sub(r"\.(\d{1,6})\d*", lambda m: "." + m[1].ljust(6, "0"), text)
            return _to_utc(datetime.fromisoformat(text.replace("Z", "+00:00")))
        now = datetime.now(timezone.utc)
        moment = _to_utc(datetime.strptime(f"{year or now.year} {text}", "%Y %b %d %H:%M:%S"))
        if year is None and moment > now + timedelta(days=1):
            moment = moment.replace(year=now.year - 1)
        return moment
    except ValueError:
        return None


def parse_ssh(line: str, year: int | None = None) -> list[Event]:
    """auth.log içindeki sshd giriş denemelerini okur."""
    syslog = _SYSLOG.match(line)
    sshd = syslog and _SSHD.match(syslog["rest"])
    if not sshd:
        return []

    message, repeat = sshd["msg"], 1
    if repeated := _REPEATED.match(message):
        message, repeat = repeated["msg"], min(int(repeated["n"]), _MAX_REPEAT)

    if match := _FAILED.match(message):
        kind = "login_failed"
    elif match := _ACCEPTED.match(message):
        kind = "login_ok"
    else:
        return []

    time, ip = _syslog_time(syslog["time"], year), _valid_ip(match["ip"])
    if time is None or ip is None:
        return []
    event = Event(time, "ssh", kind, ip, {"user": match["user"], "method": match["method"]})
    return [event] * repeat


def parse_web(line: str, year: int | None = None) -> list[Event]:
    """Apache/Nginx access.log satırlarını okur."""
    match = _ACCESS.match(line)
    ip = match and _valid_ip(match["ip"])
    if not ip:
        return []
    try:
        time = _to_utc(datetime.strptime(match["time"], "%d/%b/%Y:%H:%M:%S %z"))
    except ValueError:
        return []

    # Normalde "GET /yol HTTP/1.1". Bozuk isteklerde bütün metni yol sayarız,
    # çünkü tarayıcı araçları bazen bilerek bozuk istek gönderir.
    parts = match["request"].split(" ")
    method, path = (parts[0], " ".join(parts[1:-1])) if len(parts) >= 3 else ("-", match["request"])
    details = {
        "method": method,
        "path": path,
        "status": int(match["status"]),
        "agent": match["agent"] or "",
    }
    return [Event(time, "web", "request", ip, details)]


def parse_firewall(line: str, year: int | None = None) -> list[Event]:
    """UFW güvenlik duvarının engellediği bağlantıları okur."""
    syslog = _SYSLOG.match(line)
    match = syslog and _UFW.search(syslog["rest"])
    if not match:
        return []
    time, ip = _syslog_time(syslog["time"], year), _valid_ip(match["ip"])
    if time is None or ip is None:
        return []
    return [Event(time, "firewall", "blocked", ip, {"port": int(match["port"]), "proto": match["proto"]})]


def parse_nginx_error(line: str, year: int | None = None) -> list[Event]:
    """Nginx error.log içindeki hatalı parola girişlerini okur."""
    match = _NGINX_AUTH.match(line)
    ip = match and _valid_ip(match["ip"])
    if not ip:
        return []
    try:
        time = _to_utc(datetime.strptime(match["time"], "%Y/%m/%d %H:%M:%S"))
    except ValueError:
        return []
    return [Event(time, "nginx_error", "login_failed", ip, {"user": match["user"]})]


PARSERS = {"ssh": parse_ssh, "web": parse_web, "firewall": parse_firewall, "nginx_error": parse_nginx_error}


def is_gzip(handle: BufferedReader) -> bool:
    """Dosya adına değil, ilk iki bayta bakar: arşivin adı her zaman .gz ile bitmez.

    Baytları tüketmez; böylece geri sarılamayan girdiler de (/dev/stdin gibi) okunabilir.
    """
    return handle.peek(2)[:2] == b"\x1f\x8b"


def read_log(path: str | Path, source: str, year: int | None = None) -> list[Event]:
    """Bir log dosyasını baştan sona okur. logrotate'in sıkıştırdığı .gz dosyalarını da açar."""
    parser = PARSERS[source]
    events: list[Event] = []
    try:
        with open(path, "rb") as raw:
            data = gzip.GzipFile(fileobj=raw) if is_gzip(raw) else raw
            with TextIOWrapper(data, encoding="utf-8", errors="replace") as lines:
                for line in lines:
                    events.extend(parser(line.rstrip("\r\n"), year))
    except (EOFError, zlib.error, gzip.BadGzipFile) as error:
        raise OSError(f"{path}: gzip arşivi bozuk veya yarım") from error
    return events
