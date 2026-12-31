import gzip
from datetime import datetime, timezone

import pytest

from mini_siem.parsers import parse_firewall, parse_nginx_error, parse_ssh, parse_web, read_log

PREFIX = "Dec 20 10:15:01 lab sshd[123]: "


def test_failed_login():
    [event] = parse_ssh(PREFIX + "Failed password for invalid user admin from 203.0.113.5 port 4000 ssh2", 2026)
    assert (event.kind, event.ip, event.details["user"]) == ("login_failed", "203.0.113.5", "admin")
    assert event.time == datetime(2026, 12, 20, 10, 15, 1, tzinfo=timezone.utc)


def test_successful_key_login():
    [event] = parse_ssh(
        PREFIX + "Accepted publickey for ayse from 192.0.2.1 port 4000 ssh2: ED25519 SHA256:abc", 2026
    )
    assert (event.kind, event.details["user"]) == ("login_ok", "ayse")


def test_iso_timestamp_is_converted_to_utc():
    line = "2026-12-20T10:15:01.5+03:00 lab sshd-session[1]: Failed password for root from 203.0.113.5 port 1 ssh2"
    [event] = parse_ssh(line)
    assert event.time.hour == 7


def test_repeated_message_counts_every_attempt():
    line = PREFIX + "message repeated 3 times: [ Failed password for root from 203.0.113.5 port 1 ssh2]"
    assert len(parse_ssh(line, 2026)) == 3


def test_attacker_cannot_fake_ip_through_username():
    line = PREFIX + "Failed password for invalid user x from 192.0.2.1 port 1 ssh2 from 203.0.113.5 port 2 ssh2"
    [event] = parse_ssh(line, 2026)
    assert event.ip == "203.0.113.5"


def test_syslog_without_year_is_never_in_the_future():
    for month in ("Jan", "Jun", "Dec"):
        line = f"{month} 15 10:00:00 lab sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2"
        [event] = parse_ssh(line)
        assert (event.time - datetime.now(timezone.utc)).days < 1


def test_web_request():
    line = '203.0.113.5 - - [20/Dec/2026:13:00:00 +0300] "GET /a?b=1 HTTP/1.1" 404 12 "-" "curl/8"'
    [event] = parse_web(line)
    assert event.time.hour == 10
    assert event.details == {"method": "GET", "path": "/a?b=1", "status": 404, "agent": "curl/8"}


def test_malformed_web_request_is_kept():
    [event] = parse_web(r'203.0.113.5 - - [20/Dec/2026:13:00:00 +0000] "\x16\x03\x01" 400 0 "-" "-"')
    assert event.details["path"] == r"\x16\x03\x01"


def test_firewall_block():
    line = "Dec 20 10:15:01 lab kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.1 PROTO=TCP SPT=9 DPT=22 SYN"
    [event] = parse_firewall(line, 2026)
    assert (event.ip, event.details["port"]) == ("203.0.113.5", 22)


@pytest.mark.parametrize("parser", [parse_ssh, parse_web, parse_firewall])
@pytest.mark.parametrize("line", ["", "bozuk satır", PREFIX + "Failed password for root from ev port 1 ssh2"])
def test_unknown_lines_are_skipped(parser, line):
    assert parser(line, 2026) == []


LOGIN = PREFIX + "Failed password for root from 203.0.113.5 port 1 ssh2\n"


@pytest.mark.parametrize("name", ["auth.log.2.gz", "auth.log-20261220"])
def test_compressed_log_reads_like_plain_log(tmp_path, name):
    plain, packed = tmp_path / "auth.log", tmp_path / name
    plain.write_text(LOGIN * 3, encoding="utf-8")
    packed.write_bytes(gzip.compress((LOGIN * 3).encode()))
    assert read_log(packed, "ssh", 2026) == read_log(plain, "ssh", 2026) != []


def test_damaged_archive_is_reported(tmp_path):
    data = gzip.compress((LOGIN * 3).encode())
    damaged = {
        "yarim.gz": data[:-12],
        "bozuk.gz": data[:10] + b"\xff" * 20,
        "crc.gz": data[:-8] + bytes(8),
    }
    for name, content in damaged.items():
        (tmp_path / name).write_bytes(content)
        with pytest.raises(OSError, match=f"{name}: gzip arşivi bozuk"):
            read_log(tmp_path / name, "ssh", 2026)


NGINX = "2026/12/20 13:00:00 [error] 31#31: *7 "
CLIENT = ', client: 203.0.113.5, server: lab, request: "GET /yonetim HTTP/1.1", host: "lab"'


def test_nginx_wrong_password_and_unknown_user():
    for problem in ('user "ayse": password mismatch', 'user "ayse" was not found in "/etc/nginx/.htpasswd"'):
        [event] = parse_nginx_error(NGINX + problem + CLIENT)
        assert (event.kind, event.ip, event.details["user"]) == ("login_failed", "203.0.113.5", "ayse")
        assert event.time == datetime(2026, 12, 20, 13, 0, tzinfo=timezone.utc)


def test_nginx_client_cannot_be_faked():
    fake = CLIENT + ', referrer: "x, client: 192.0.2.1, server: y"'
    assert parse_nginx_error(NGINX + 'user "a": password mismatch' + fake)[0].ip == "203.0.113.5"
    assert [e.ip for e in parse_nginx_error(NGINX + 'user "b, client 192.0.2.1": password mismatch' + CLIENT)] == ["203.0.113.5"]
    assert parse_nginx_error(NGINX + 'open() "/var/www/yok" failed (2: No such file or directory)' + CLIENT) == []


@pytest.mark.parametrize("time", ["2026-12-20T07:15:01Z", "2026-12-20T07:15:01.123456789+00:00"])
def test_other_iso_spellings(time):
    [event] = parse_ssh(f"{time} lab sshd[1]: Failed password for root from 203.0.113.5 port 1 ssh2")
    assert event.time.replace(microsecond=0) == datetime(2026, 12, 20, 7, 15, 1, tzinfo=timezone.utc)
