import json
from pathlib import Path

import pytest

from mini_siem.cli import main
from mini_siem.config import load_settings
from mini_siem.rules import Settings


def write(tmp_path, text):
    path = tmp_path / "ayarlar.json"
    path.write_text(text, encoding="utf-8")
    return path


def test_missing_settings_keep_their_defaults(tmp_path):
    settings = load_settings(write(tmp_path, '{"port_scan_ports": 50}'))
    assert settings == Settings(port_scan_ports=50)


def test_example_file_matches_the_defaults():
    assert load_settings(Path(__file__).parent.parent / "ayarlar.ornek.json") == Settings()


@pytest.mark.parametrize(
    "text, problem",
    [
        ('{"port_scan_port": 5}', "port_scan_port"),
        ('{"port_scan_ports": 0}', "port_scan_ports"),
        ('{"port_scan_ports": "5"}', "port_scan_ports"),
        ('{"port_scan_ports": true}', "port_scan_ports"),
        ("[5]", "ayarlar"),
        ('{"disabled_rules": ["port_tarama"]}', "port_tarama"),
        ('{"disabled_rules": "port_scan"}', "liste"),
        ('{"port_scan_ports": 5,\n}', "JSON"),
    ],
)
def test_wrong_settings_are_explained(tmp_path, capsys, text, problem):
    assert main(["--demo", "--config", str(write(tmp_path, text))]) == 1
    assert problem in capsys.readouterr().err


def test_demo_uses_the_settings(tmp_path, capsys):
    config = write(tmp_path, json.dumps({"port_scan_ports": 27, "request_flood_count": 151}))
    assert main(["--demo", "--config", str(config)]) == 0
    output = capsys.readouterr().out
    assert "farklı port" not in output and "yoğun web isteği" not in output


def test_disabled_rules_do_not_run(tmp_path, capsys):
    config = write(tmp_path, '{"disabled_rules": ["port_scan", "web_scanner_agent"]}')
    assert main(["--demo", "--config", str(config)]) == 0
    assert "8 uyarı" in capsys.readouterr().out
