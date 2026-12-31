from datetime import datetime, timedelta, timezone

from mini_siem.models import Alert
from mini_siem.timeline import MAX_ROWS, build_timeline

START = datetime(2026, 12, 20, tzinfo=timezone.utc)


def alert(ip, first, last, severity="low"):
    return Alert("test", severity, ip, START + timedelta(hours=first), START + timedelta(hours=last), 1, "mesaj")


def test_positions_are_percentages_of_the_whole_period():
    timeline = build_timeline([alert("192.0.2.1", 0, 1), alert("192.0.2.1", 5, 10)])
    [(ip, marks)] = timeline["rows"]
    assert ip == "192.0.2.1"
    assert [(start, end) for _, start, end in marks] == [(0, 10), (50, 100)]
    assert timeline["middle"] == START + timedelta(hours=5)


def test_most_serious_ip_is_first_and_most_serious_alert_is_drawn_last():
    alerts = [alert("192.0.2.1", 0, 1), alert("192.0.2.2", 2, 3, "critical"), alert("192.0.2.2", 2, 4)]
    rows = build_timeline(alerts)["rows"]
    assert [ip for ip, _ in rows] == ["192.0.2.2", "192.0.2.1"]
    assert rows[0][1][-1][0].severity == "critical"


def test_too_many_ips_are_counted_not_drawn():
    timeline = build_timeline([alert(f"192.0.2.{i}", i, i + 1) for i in range(MAX_ROWS + 3)])
    assert (len(timeline["rows"]), timeline["hidden"]) == (MAX_ROWS, 3)


def test_nothing_to_draw():
    assert build_timeline([]) is None
    assert build_timeline([alert("192.0.2.1", 1, 1)]) is None
