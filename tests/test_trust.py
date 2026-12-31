from datetime import datetime, timezone

import pytest

from mini_siem import cli
from mini_siem.models import Alert
from mini_siem.trust import parse_network, split_trusted

NOW = datetime(2026, 12, 20, tzinfo=timezone.utc)


def alert(ip, severity="high"):
    return Alert("test", severity, ip, NOW, NOW, 1, "mesaj")


def test_single_ip_and_network_are_hidden():
    alerts = [alert("192.0.2.10"), alert("192.0.2.11"), alert("203.0.113.5"), alert("2001:db8::1")]
    shown, hidden = split_trusted(alerts, [parse_network("192.0.2.10"), parse_network("2001:db8::/32")])
    assert [a.ip for a in shown] == ["192.0.2.11", "203.0.113.5"]
    assert hidden == 2


def test_critical_alerts_are_never_hidden():
    critical = alert("192.0.2.10", "critical")
    assert split_trusted([critical], [parse_network("192.0.2.0/24")]) == ([critical], 0)


def test_demo_reports_how_many_alerts_were_hidden(capsys):
    assert cli.main(["--demo", "--trust", "198.51.100.77"]) == 0
    output = capsys.readouterr()
    assert "198.51.100.77" not in output.out
    assert "5 uyarı gizlendi" in output.err


def test_invalid_network_is_rejected(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--demo", "--trust", "300.1.1.1"])
    assert "geçersiz IP veya ağ: 300.1.1.1" in capsys.readouterr().err


def test_live_alerts_from_trusted_ip_are_hidden(tmp_path, monkeypatch, capsys):
    log = tmp_path / "auth.log"
    log.touch()
    waits = []

    def fake_sleep(_):
        # İlk beklemede iki IP'den saldırı ekler, ikincisinde Ctrl+C'ye basılmış gibi yapar.
        if waits:
            raise KeyboardInterrupt
        waits.append(1)
        log.write_text(
            "".join(
                f"Dec 20 10:15:0{i} lab sshd[1]: Failed password for root from {ip} port 1 ssh2\n"
                for ip in ("192.0.2.10", "203.0.113.5")
                for i in range(5)
            ),
            encoding="utf-8",
        )

    monkeypatch.setattr("mini_siem.watch.time.sleep", fake_sleep)
    assert cli.main(["--ssh", str(log), "--year", "2026", "--follow", "--trust", "192.0.2.10"]) == 0
    out = capsys.readouterr().out
    assert "203.0.113.5" in out and "192.0.2.10" not in out


def test_alert_with_many_ips_is_hidden_only_if_all_are_trusted():
    shared = Alert("test", "high", "192.0.2.10", NOW, NOW, 2, "mesaj", {"ips": ["192.0.2.10", "203.0.113.5"]})
    assert split_trusted([shared], [parse_network("192.0.2.0/24")]) == ([shared], 0)
    assert split_trusted([shared], [parse_network("192.0.2.0/24"), parse_network("203.0.113.5")]) == ([], 1)
