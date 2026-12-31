import csv
import json
from datetime import datetime, timezone

from mini_siem.cli import main
from mini_siem.dashboard import create_app
from mini_siem.models import Alert
from mini_siem.report import to_csv, to_text

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)


def alert(message, severity="high"):
    return Alert("test", severity, "203.0.113.5", NOW, NOW, 1, message, {"user": message})


def test_demo_finds_every_planted_attack(tmp_path, capsys):
    report = tmp_path / "report.json"
    assert main(["--demo", "--json", str(report)]) == 0
    assert "10 uyarı" in capsys.readouterr().out
    data = json.loads(report.read_text(encoding="utf-8"))
    assert data["summary"]["by_severity"] == {"critical": 1, "high": 5, "medium": 2, "low": 2}
    assert not any(a["ip"].startswith("192.0.2.") for a in data["alerts"])  # Normal kullanıcılar temiz.


def test_missing_file_is_reported(capsys):
    assert main(["--ssh", "yok.log"]) == 1
    assert "yok.log" in capsys.readouterr().err


def test_terminal_output_strips_control_characters():
    assert "\033" not in to_text([], [alert("\033[2Jroot")])


def test_dashboard_escapes_log_content():
    page = create_app(lambda: ([], [alert("<script>alert(1)</script>")])).test_client().get("/")
    assert page.status_code == 200
    assert b"<script" not in page.data


def test_dashboard_filters_by_severity():
    client = create_app(lambda: ([], [alert("birinci"), alert("ikinci", "low")])).test_client()
    page = client.get("/?severity=low").text
    assert "ikinci" in page and "birinci" not in page


def test_dashboard_rejects_foreign_host():
    client = create_app(lambda: ([], [])).test_client()
    assert client.get("/", headers={"Host": "kotu.example"}).status_code == 400


def test_live_dashboard_shows_new_alerts():
    alerts = [alert("birinci")]
    client = create_app(lambda: ([], alerts), live=True).test_client()
    assert "ikinci" not in client.get("/").text
    alerts = [alert("birinci"), alert("ikinci")]
    assert "ikinci" in client.get("/").text
    assert len(client.get("/api/alerts").json["alerts"]) == 2


def test_only_live_dashboard_allows_its_own_script():
    static = create_app(lambda: ([], [])).test_client().get("/")
    live = create_app(lambda: ([], []), live=True).test_client().get("/")
    assert "live.js" not in static.text and "script-src" not in static.headers["Content-Security-Policy"]
    assert "live.js" in live.text and live.headers["Content-Security-Policy"].endswith("script-src 'self'")


def test_csv_has_one_row_per_alert(tmp_path):
    report = tmp_path / "report.csv"
    assert main(["--demo", "--csv", str(report)]) == 0
    with open(report, encoding="utf-8-sig", newline="") as file:
        rows = list(csv.DictReader(file))
    assert len(rows) == 10
    assert (rows[0]["severity"], json.loads(rows[0]["evidence"])["user"]) == ("critical", "deploy")


def test_csv_cells_cannot_become_formulas():
    row = list(csv.reader(to_csv([alert('=HYPERLINK("http://kotu")')]).splitlines()))[1]
    assert row[6].startswith("'=")


def test_dashboard_filters_by_ip():
    other = Alert("test", "high", "198.51.100.9", NOW, NOW, 1, "ikinci")
    client = create_app(lambda: ([], [alert("birinci"), other])).test_client()
    page = client.get("/?ip=198.51.100.9").text
    assert "ikinci" in page and "birinci" not in page
    assert "/?severity=high&amp;ip=198.51.100.9" in page  # Önem süzgeci seçilen IP'yi korur.
    assert "birinci" in client.get("/?ip=<b>").text  # Tanınmayan IP yok sayılır.


def test_dashboard_shows_how_many_ips_took_part():
    shared = Alert("test", "high", "203.0.113.1", NOW, NOW, 3, "mesaj", {"ips": ["203.0.113.1", "203.0.113.2", "203.0.113.3"]})
    page = create_app(lambda: ([], [shared])).test_client().get("/").text
    assert "ve 2 IP daha" in page


def test_dashboard_draws_the_timeline_of_the_shown_alerts():
    later = Alert("test", "low", "198.51.100.9", NOW, NOW.replace(hour=5), 1, "ikinci")
    client = create_app(lambda: ([], [alert("birinci"), later])).test_client()
    assert client.get("/").text.count("<circle") == 2
    assert client.get("/?severity=low").text.count("<circle") == 1
    assert "Zaman çizelgesi" not in client.get("/?severity=high").text  # Tek an, çizilecek süre yok.


def test_dashboard_offers_the_alerts_as_csv():
    response = create_app(lambda: ([], [alert("birinci")])).test_client().get("/api/alerts.csv")
    assert response.mimetype == "text/csv" and "uyarilar.csv" in response.headers["Content-Disposition"]
    assert "birinci" in response.data.decode("utf-8-sig")
