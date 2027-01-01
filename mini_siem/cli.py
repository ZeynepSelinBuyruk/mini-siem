"""Komut satırı arayüzü: `python -m mini_siem`."""

import argparse
import logging
import sys
import threading
from datetime import datetime
from pathlib import Path

from .config import load_settings
from .models import Alert, Event
from .parsers import PARSERS, read_log
from .period import in_period, parse_moment
from .report import alert_line, to_csv, to_json, to_text
from .rules import Settings, run_rules
from .trust import Network, parse_network, split_trusted
from .watch import LogTail, Watcher, follow

SAMPLE_DIR = Path(__file__).resolve().parent.parent / "sample_logs"
SAMPLE_YEAR = 2026  # Örnek syslog satırlarında yıl yazmaz.


def network_argument(text: str) -> Network:
    try:
        return parse_network(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"geçersiz IP veya ağ: {text}") from None


def moment_argument(text: str) -> datetime:
    try:
        return parse_moment(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"geçersiz zaman: {text} (örnek: 24h, 7d, 2026-12-20T09:00)") from None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mini_siem", description="Log dosyalarını inceler ve şüpheli davranışlar için uyarı üretir."
    )
    parser.add_argument("--ssh", metavar="DOSYA", action="append", default=[], help="SSH auth.log dosyası")
    parser.add_argument("--web", metavar="DOSYA", action="append", default=[], help="Apache/Nginx access.log dosyası")
    parser.add_argument("--firewall", metavar="DOSYA", action="append", default=[], help="UFW güvenlik duvarı logu")
    parser.add_argument(
        "--nginx-error", metavar="DOSYA", action="append", default=[], help="Nginx error.log dosyası (hatalı parolalar)"
    )
    parser.add_argument("--demo", action="store_true", help="sample_logs klasöründeki örnek logları kullan")
    parser.add_argument("--year", type=int, help="yıl yazmayan syslog satırlarının yılı (varsayılan: bu yıl)")
    parser.add_argument(
        "--since", metavar="ZAMAN", type=moment_argument, help="bu andan sonrasını incele (30m, 24h, 7d veya tarih)"
    )
    parser.add_argument("--until", metavar="ZAMAN", type=moment_argument, help="bu andan öncesini incele")
    parser.add_argument(
        "--trust",
        metavar="IP",
        action="append",
        default=[],
        type=network_argument,
        help="bu IP'nin veya ağın (192.0.2.0/24) kritik olmayan uyarılarını gizle",
    )
    parser.add_argument("--config", metavar="DOSYA", help="kural eşiklerini JSON dosyasından oku")
    parser.add_argument("--json", metavar="DOSYA", help="raporu JSON olarak da kaydet")
    parser.add_argument("--csv", metavar="DOSYA", help="uyarıları CSV olarak da kaydet")
    parser.add_argument("--follow", action="store_true", help="logları canlı izle, yeni uyarıları anında yaz")
    parser.add_argument("--serve", action="store_true", help="web panelini aç")
    parser.add_argument("--port", type=int, default=5000, help="panelin portu (varsayılan: 5000)")
    return parser


def log_files(args: argparse.Namespace) -> list[tuple[str, str]]:
    """Verilen dosyalar, log türüyle birlikte. Her türün seçeneği PARSERS'taki adını taşır."""
    return [(source, path) for source in PARSERS for path in getattr(args, source)]


def load_events(args: argparse.Namespace) -> list[Event]:
    sources = [(source, path, args.year) for source, path in log_files(args)]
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
    return in_period(events, args.since, args.until)


def find_alerts(events: list[Event], trusted: list[Network], settings: Settings) -> list[Alert]:
    alerts, hidden = split_trusted(run_rules(events, settings), trusted)
    if hidden:
        # Sessizce gizlemeyiz: fazla geniş bir ağ yazıldıysa fark edilsin.
        print(f"Not: güvenilen IP'lerden gelen {hidden} uyarı gizlendi.", file=sys.stderr)
    return alerts


def start_live_dashboard(watcher: Watcher, args: argparse.Namespace) -> None:
    """Paneli arka planda açar; ana thread logları izlemeye devam eder."""
    from werkzeug.serving import make_server

    from .dashboard import create_app

    def report() -> tuple[list[Event], list[Alert]]:
        events, alerts = watcher.latest
        return events, split_trusted(alerts, args.trust)[0]

    # Sayfa sürekli yenilendiği için istek kayıtları terminaldeki uyarıları boğardı.
    logging.getLogger("werkzeug").setLevel(logging.WARNING)
    server = make_server("127.0.0.1", args.port, create_app(report, live=True), threaded=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"\nPanel: http://127.0.0.1:{server.server_port}")


def watch_logs(args: argparse.Namespace, settings: Settings) -> None:
    """Önce mevcut kayıtların raporunu, sonra yeni uyarıları yazar."""
    color = sys.stdout.isatty()
    tails = [LogTail(path, source, args.year) for source, path in log_files(args)]
    try:
        events = in_period([event for tail in tails for event in tail.poll()], args.since, None)
        watcher = Watcher(settings)
        watcher.feed(events)  # Rapordaki uyarılar bir daha bildirilmez.
        print(to_text(events, find_alerts(events, args.trust, settings), color))
        if args.serve:
            start_live_dashboard(watcher, args)
        print("\nCanlı izleniyor, durdurmak için Ctrl+C.", flush=True)
        for alert in follow(tails, watcher):
            if split_trusted([alert], args.trust)[0]:
                print(alert_line(alert, color), flush=True)
    except KeyboardInterrupt:
        print("\nİzleme durduruldu.")
    finally:
        for tail in tails:
            tail.close()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not (args.demo or log_files(args)):
        parser.error("en az bir log dosyası verin veya --demo kullanın")

    if args.follow and (args.demo or args.json or args.csv or args.until):
        parser.error("--follow; --demo, --json, --csv ve --until ile birlikte kullanılamaz")

    try:
        settings = load_settings(args.config) if args.config else Settings()
        if args.follow:
            watch_logs(args, settings)
            return 0
        events = load_events(args)
        alerts = find_alerts(events, args.trust, settings)
        print(to_text(events, alerts, color=sys.stdout.isatty()))
        if args.json:
            Path(args.json).write_text(to_json(events, alerts) + "\n", encoding="utf-8")
            print(f"\nJSON raporu: {args.json}")
        if args.csv:
            # utf-8-sig: Excel, Türkçe karakterleri ancak dosyanın başındaki işaretle doğru açar.
            Path(args.csv).write_text(to_csv(alerts), encoding="utf-8-sig")
            print(f"\nCSV raporu: {args.csv}")
    except (OSError, ValueError) as error:
        print(f"Hata: {error}", file=sys.stderr)
        return 1

    if args.serve:
        from .dashboard import create_app

        # Yalnızca bu bilgisayardan erişilebilir: panelde giriş ekranı yok.
        create_app(lambda: (events, alerts)).run(host="127.0.0.1", port=args.port)
    return 0
