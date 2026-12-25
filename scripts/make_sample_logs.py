"""sample_logs klasöründeki örnek logları üretir.

Bütün veriler uydurmadır. Dış IP'ler, belgelerde kullanılmak üzere ayrılmış
aralıklardan gelir (RFC 5737), yani gerçek kimseye ait değildir.
Rastgelelik sabit tohumla başlar: her çalıştırma aynı dosyaları üretir.
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "sample_logs"
DAY = datetime(2026, 12, 20)
OFFICE = ["192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.13"]
BROWSER = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0"
rng = random.Random(42)


def at(hour, minute=0, second=0):
    return DAY + timedelta(hours=hour, minutes=minute, seconds=second)


def save(name, rows, time_format=None):
    rows.sort(key=lambda row: row[0])
    lines = [f"{time.strftime(time_format)} {text}" if time_format else text for time, text in rows]
    (OUT / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def ssh_logs():
    rows = []

    def add(time, message):
        rows.append((time, f"lab-server sshd[{rng.randint(1000, 9999)}]: {message}"))

    for hour in range(8, 18):  # Normal gün: ofisten girişler, arada bir yanlış şifre.
        ip, user = rng.choice(OFFICE), rng.choice(["ayse", "mehmet", "deploy"])
        minute, port = rng.randint(0, 50), rng.randint(40000, 60000)
        if hour % 4 == 0:
            add(at(hour, minute), f"Failed password for {user} from {ip} port {port} ssh2")
        add(at(hour, minute, 20), f"Accepted password for {user} from {ip} port {port} ssh2")

    names = ["root", "admin", "test", "oracle", "ubuntu", "postgres", "guest", "git"]
    for i in range(40):  # Sözlük saldırısı, başarısız.
        name = names[i % len(names)]
        who = name if name == "root" else f"invalid user {name}"
        add(at(3, 12) + timedelta(seconds=3 * i), f"Failed password for {who} from 203.0.113.45 port {41000 + i} ssh2")
    for i in range(12):  # Tek hesaba saldırı, sonunda başarılı.
        add(at(14, 5) + timedelta(seconds=5 * i), f"Failed password for deploy from 198.51.100.23 port {52000 + i} ssh2")
    add(at(14, 6, 10), "Accepted password for deploy from 198.51.100.23 port 52044 ssh2")
    save("auth.log", rows, "%b %d %H:%M:%S")


def web_logs():
    rows = []

    def add(time, ip, path, status, agent=BROWSER):
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000")
        size = rng.randint(200, 9000)
        rows.append((time, f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} {size} "-" "{agent}"'))

    pages = ["/", "/hakkinda", "/iletisim", "/urunler", "/static/site.css", "/urunler?id=7"]
    for _ in range(250):
        add(at(8) + timedelta(seconds=rng.randint(0, 36000)), rng.choice(OFFICE), rng.choice(pages), 200)
    add(at(11, 2), OFFICE[0], "/eski-sayfa", 404)

    for i in range(150):  # Dakikada 100'den fazla istek.
        add(at(16, 40) + timedelta(seconds=i * 0.3), "203.0.113.99", "/giris", 200, "python-requests/2.32")
    missing = ["admin", "wp-login.php", ".env", "backup.zip", "phpmyadmin", ".git/config", "old", "test", "db.sql",
               "config.php", "server-status", "console", "api/v1/users", "shell.php", "login.jsp", "setup", "private",
               "logs", "tmp", "dump.sql"]
    for i, path in enumerate(missing):
        add(at(9, 30) + timedelta(seconds=i), "198.51.100.77", f"/{path}", 404, "gobuster/3.6")
    for i, path in enumerate([
        "/urunler?id=7%27%20OR%20%271%27=%271",
        "/urunler?id=7+UNION+SELECT+user,password+FROM+users",
        "/indir?dosya=../../../../etc/passwd",
        "/ara?q=%3Cscript%3Ealert(1)%3C/script%3E",
    ]):
        add(at(9, 41, i * 10), "198.51.100.77", path, 403, "sqlmap/1.9")
    save("access.log", rows)


def firewall_logs():
    rows = []

    def add(time, ip, port):
        rows.append((time, f"lab-server kernel: [UFW BLOCK] IN=eth0 OUT= SRC={ip} DST=192.0.2.1 LEN=44 TTL=52 "
                           f"PROTO=TCP SPT={rng.randint(40000, 60000)} DPT={port} WINDOW=1024 SYN"))

    for hour in range(0, 24, 2):  # İnternetin olağan gürültüsü.
        add(at(hour, rng.randint(0, 59)), f"203.0.113.{rng.randint(150, 250)}", rng.choice([23, 445, 3389]))
    ports = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 3306, 3389, 5432, 5900,
             6379, 8080, 8443, 9200, 27017]
    for i, port in enumerate(rng.sample(ports, len(ports))):
        add(at(2, 58) + timedelta(seconds=i * 0.5), "203.0.113.45", port)
    save("ufw.log", rows, "%b %d %H:%M:%S")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    ssh_logs()
    web_logs()
    firewall_logs()
    print(f"Örnek loglar yazıldı: {OUT}")
