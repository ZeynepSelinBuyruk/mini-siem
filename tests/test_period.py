from datetime import datetime, timedelta, timezone

import pytest

from mini_siem import cli
from mini_siem.models import Event
from mini_siem.period import in_period, parse_moment

NOW = datetime(2026, 12, 20, 12, tzinfo=timezone.utc)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("30m", NOW - timedelta(minutes=30)),
        ("24h", NOW - timedelta(hours=24)),
        ("7d", NOW - timedelta(days=7)),
        ("2026-12-20", datetime(2026, 12, 20, tzinfo=timezone.utc)),
        ("2026-12-20T09:00", datetime(2026, 12, 20, 9, tzinfo=timezone.utc)),
        ("2026-12-20T09:00:00Z", datetime(2026, 12, 20, 9, tzinfo=timezone.utc)),
        ("2026-12-20T09:00+03:00", datetime(2026, 12, 20, 6, tzinfo=timezone.utc)),
    ],
)
def test_moments(text, expected):
    assert parse_moment(text, NOW) == expected


@pytest.mark.parametrize("text", ["", "dün", "24", "5y", "-3h", "20.12.2026", "9999999999d"])
def test_invalid_moments_are_rejected(text, capsys):
    with pytest.raises(ValueError):
        parse_moment(text, NOW)
    with pytest.raises(SystemExit):
        cli.main(["--demo", f"--since={text}"])
    assert "geçersiz zaman" in capsys.readouterr().err


def test_period_includes_start_but_not_end():
    events = [Event(NOW + timedelta(hours=i), "web", "request", "203.0.113.5") for i in range(4)]
    assert in_period(events, NOW + timedelta(hours=1), NOW + timedelta(hours=3)) == events[1:3]
    assert in_period(events, None, None) == events


def test_demo_can_be_narrowed_to_one_hour(capsys):
    assert cli.main(["--demo", "--since", "2026-12-20T09:00", "--until", "2026-12-20T10:00"]) == 0
    out = capsys.readouterr().out
    assert "5 uyarı, 1 şüpheli IP" in out and "198.51.100.77" in out


def test_live_report_skips_old_events_but_keeps_watching(tmp_path, monkeypatch, capsys):
    log = tmp_path / "auth.log"
    attack = "Dec {} 10:15:0{} lab sshd[1]: Failed password for root from {} port 1 ssh2\n"
    log.write_text("".join(attack.format(10, i, "198.51.100.9") for i in range(5)), encoding="utf-8")
    waits = []

    def fake_sleep(_):
        # İlk beklemede yeni saldırı ekler, ikincisinde Ctrl+C'ye basılmış gibi yapar.
        if waits:
            raise KeyboardInterrupt
        waits.append(1)
        with open(log, "a", encoding="utf-8") as handle:
            handle.write("".join(attack.format(20, i, "203.0.113.5") for i in range(5)))

    monkeypatch.setattr("mini_siem.watch.time.sleep", fake_sleep)
    assert cli.main(["--ssh", str(log), "--year", "2026", "--follow", "--since", "2026-12-15"]) == 0
    out = capsys.readouterr().out
    assert "0 olay incelendi" in out and "198.51.100.9" not in out and "203.0.113.5" in out


def test_follow_rejects_until():
    with pytest.raises(SystemExit):
        cli.main(["--ssh", "auth.log", "--follow", "--until", "1h"])
