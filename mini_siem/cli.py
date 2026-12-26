"""Komut satırı arayüzü: `python -m mini_siem`."""

import argparse
import sys
from pathlib import Path

from .models import Event
from .parsers import read_log
from .report import alert_line, to_json, to_text
from .rules import run_rules
from .watch import LogTail, Watcher, follow

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"
SAMPLE_YEAR = 2026  # Örnek syslog satırlarında yıl yazmaz.


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mini_siem", description="Log dosyalarını inceler ve şüpheli davranışlar için uyarı üretir."
    )
    parser.add_argument("--ssh", metavar="DOSYA", action="append", default=[], help="SSH auth.log dosyası")
    parser.add_argument("--web", metavar="DOSYA", action="append", default=[], help="Apache/Nginx access.log dosyası")
    parser.add_argument("--firewall", metavar="DOSYA", action="append", default=[], help="UFW güvenlik duvarı logu")
    parser.add_argument("--demo", action="store_true", help="sample_logs klasöründeki örnek logları kullan")
    parser.add_argument("--year", type=int, help="yıl yazmayan syslog satırlarının yılı (varsayılan: bu yıl)")
    parser.add_argument("--json", metavar="DOSYA", help="raporu JSON olarak da kaydet")
    parser.add_argument("--follow", action="store_true", help="logları canlı izle, yeni uyarıları anında yaz")
    parser.add_argument("--serve", action="store_true", help="web panelini aç")
    parser.add_argument("--port", type=int, default=5000, help="panelin portu (varsayılan: 5000)")
    return parser


def load_events(args: argparse.Namespace) -> list[Event]:
    sources = [
        (source, path, args.year) for source in ("ssh", "web", "firewall") for path in getattr(args, source)
    ]
    if args.demo:
        sources += [
            ("ssh", SAMPLE_DIR / "auth.log", SAMPLE_YEAR),
            ("web", SAMPLE_DIR / "access.log", SAMPLE_YEAR),
            ("firewall", SAMPLE_DIR / "ufw.log", SAMPLE_YEAR),
        ]
    events: list[Event] = []
    for source, path, year in sources:
        found = read_log(path, source, year)
        if not found:
            print(f"Uyarı: {path} içinde tanınan {source} kaydı yok.", file=sys.stderr)
        events.extend(found)
    return events


def watch_logs(args: argparse.Namespace) -> None:
    """Önce mevcut kayıtların raporunu, sonra yeni uyarıları yazar."""
    color = sys.stdout.isatty()
    tails = [
        LogTail(path, source, args.year) for source in ("ssh", "web", "firewall") for path in getattr(args, source)
    ]
    try:
        events = [event for tail in tails for event in tail.poll()]
        watcher = Watcher()
        watcher.feed(events)  # Rapordaki uyarılar bir daha bildirilmez.
        print(to_text(events, run_rules(events), color))
        print("\nCanlı izleniyor, durdurmak için Ctrl+C.", flush=True)
        for alert in follow(tails, watcher):
            print(alert_line(alert, color), flush=True)
    except KeyboardInterrupt:
        print("\nİzleme durduruldu.")
    finally:
        for tail in tails:
            tail.close()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.demo or args.ssh or args.web or args.firewall):
        parser.error("en az bir log dosyası verin veya --demo kullanın")

    if args.follow and (args.demo or args.serve or args.json):
        parser.error("--follow; --demo, --serve ve --json ile birlikte kullanılamaz")

    try:
        if args.follow:
            watch_logs(args)
            return 0
        events = load_events(args)
        alerts = run_rules(events)
        print(to_text(events, alerts, color=sys.stdout.isatty()))
        if args.json:
            Path(args.json).write_text(to_json(events, alerts) + "\n", encoding="utf-8")
            print(f"\nJSON raporu: {args.json}")
    except OSError as error:
        print(f"Hata: {error}", file=sys.stderr)
        return 1

    if args.serve:
        from .dashboard import create_app

        # Yalnızca bu bilgisayardan erişilebilir: panelde giriş ekranı yok.
        create_app(events, alerts).run(host="127.0.0.1", port=args.port)
    return 0
