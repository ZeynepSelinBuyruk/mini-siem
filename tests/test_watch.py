import gzip
import json
import re
import urllib.request
from datetime import datetime, timedelta, timezone

import pytest

from mini_siem import cli
from mini_siem.models import Event
from mini_siem.watch import KEEP_SECONDS, LogTail, Watcher

START = datetime(2026, 12, 20, tzinfo=timezone.utc)
IP = "203.0.113.5"


def line(second, result="Failed"):
    return f"Dec 20 10:15:{second:02} lab sshd[1]: {result} password for root from {IP} port 1 ssh2\n"


def append(path, text):
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(text)


def ssh(second, kind="login_failed"):
    return Event(START + timedelta(seconds=second), "ssh", kind, IP, {"user": "root", "method": "password"})


def web(second, path):
    return Event(START + timedelta(seconds=second), "web", "request", IP, {"path": path, "status": 200, "agent": ""})


@pytest.fixture
def log(tmp_path):
    path = tmp_path / "auth.log"
    path.write_text(line(0), encoding="utf-8")
    return path


@pytest.fixture
def tail(log):
    tail = LogTail(log, "ssh", 2026)
    yield tail
    tail.close()


def test_tail_reads_only_new_lines(log, tail):
    assert len(tail.poll()) == 1
    assert tail.poll() == []
    append(log, line(1) + line(2))
    assert [e.time.second for e in tail.poll()] == [1, 2]


def test_tail_waits_for_unfinished_line(log, tail):
    tail.poll()
    append(log, line(1)[:30])
    assert tail.poll() == []
    append(log, line(1)[30:])
    assert [e.time.second for e in tail.poll()] == [1]


def test_tail_survives_rotation(log, tail):
    tail.poll()
    append(log, line(1))
    log.rename(log.with_suffix(".1"))
    assert [e.time.second for e in tail.poll()] == [1]  # Yeni dosya henüz yok.
    append(log.with_suffix(".1"), line(2))
    log.write_text(line(3), encoding="utf-8")
    assert [e.time.second for e in tail.poll()] == [2, 3]


def test_tail_survives_truncation(log, tail):
    append(log, line(1))
    tail.poll()
    log.write_text(line(2), encoding="utf-8")
    assert [e.time.second for e in tail.poll()] == [2]


def test_ongoing_attack_is_reported_once():
    watcher = Watcher()
    reported = [alert.rule for i in range(30) for alert in watcher.feed([ssh(i)])]
    assert reported == ["ssh_brute_force"]


def test_login_after_attack_is_reported_when_it_happens():
    watcher = Watcher()
    watcher.feed([ssh(i) for i in range(5)])
    assert [a.rule for a in watcher.feed([ssh(10, "login_ok")])] == ["ssh_login_after_brute_force"]


def test_second_attack_is_a_new_alert():
    watcher = Watcher()
    assert len(watcher.feed([ssh(i) for i in range(5)])) == 1
    assert len(watcher.feed([ssh(1000 + i) for i in range(5)])) == 1


def test_different_web_attacks_are_reported_separately():
    watcher = Watcher()
    assert len(watcher.feed([web(0, "/?q=<script>")])) == 1
    assert len(watcher.feed([web(0, "/../../etc/passwd")])) == 1
    assert watcher.feed([web(1, "/?q=<script>")]) == []


def test_old_events_are_forgotten():
    watcher = Watcher()
    watcher.feed([ssh(i) for i in range(4)], now=0)
    assert watcher.feed([ssh(4)], now=KEEP_SECONDS + 1) == []


def test_follow_prints_new_alerts(log, monkeypatch, capsys):
    rounds = iter([lambda: append(log, "".join(line(i) for i in range(1, 5)))])

    def fake_sleep(_):
        # İlk beklemede loga satır ekler, ikincisinde Ctrl+C'ye basılmış gibi yapar.
        step = next(rounds, None)
        if step is None:
            raise KeyboardInterrupt
        step()

    monkeypatch.setattr("mini_siem.watch.time.sleep", fake_sleep)
    assert cli.main(["--ssh", str(log), "--year", "2026", "--follow"]) == 0
    before, after = capsys.readouterr().out.split("Canlı izleniyor")
    assert "Uyarı yok." in before
    assert after.count("5 başarısız SSH girişi") == 1


def test_follow_rejects_demo():
    with pytest.raises(SystemExit):
        cli.main(["--demo", "--follow"])


def test_follow_with_dashboard_serves_current_alerts(log, monkeypatch, capsys):
    pages = []

    def fake_sleep(_):
        # İlk beklemede loga satır ekler, ikincisinde paneli okuyup Ctrl+C'ye basılmış gibi yapar.
        if not pages:
            pages.append(None)
            append(log, "".join(line(i) for i in range(1, 5)))
            return
        address = re.search(r"http://\S+", capsys.readouterr().out)[0]
        with urllib.request.urlopen(f"{address}/api/alerts") as response:
            pages.append(json.load(response))
        raise KeyboardInterrupt

    monkeypatch.setattr("mini_siem.watch.time.sleep", fake_sleep)
    assert cli.main(["--ssh", str(log), "--year", "2026", "--follow", "--serve", "--port", "0"]) == 0
    assert [a["rule"] for a in pages[1]["alerts"]] == ["ssh_brute_force"]
    assert pages[1]["summary"]["events"] == 5


def test_follow_rejects_compressed_log(tmp_path, capsys):
    path = tmp_path / "auth.log.2.gz"
    path.write_bytes(gzip.compress(line(0).encode()))
    assert cli.main(["--ssh", str(path), "--follow"]) == 1
    assert "canlı izlenemez" in capsys.readouterr().err


def test_each_kind_of_leaked_file_is_reported():
    watcher = Watcher()
    assert len(watcher.feed([web(0, "/.env")])) == 1
    assert len(watcher.feed([web(0, "/db.sql")])) == 1
    assert watcher.feed([web(1, "/.env")]) == []


def test_distributed_attack_is_reported_once_even_if_the_top_ip_changes():
    start = datetime(2026, 12, 20, tzinfo=timezone.utc)

    def failure(second, ip):
        return Event(start + timedelta(seconds=second), "ssh", "login_failed", ip, {"user": "root"})

    watcher = Watcher()
    [alert] = watcher.feed([failure(i, f"203.0.113.{i}") for i in range(10)])
    assert alert.ip == "203.0.113.0"
    assert watcher.feed([failure(20, "203.0.113.9"), failure(21, "203.0.113.9")]) == []
