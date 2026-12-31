"""Kural eşiklerini JSON ayar dosyasından okur."""

import json
from dataclasses import fields
from pathlib import Path

from .rules import RULES, Settings


def load_settings(path: str | Path) -> Settings:
    """Dosyada yazmayan ayarlar varsayılan değerinde kalır; hatalı dosyada ValueError fırlatır."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        raise ValueError(f"{path}: geçerli bir JSON değil ({error.lineno}. satır)") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path}: ayarlar {{...}} içinde yazılmalı")

    disabled = data.pop("disabled_rules", [])
    if not isinstance(disabled, list):
        raise ValueError(f"{path}: disabled_rules bir liste olmalı")
    rule_names = [rule.__name__ for rule in RULES]
    for name in disabled:
        if name not in rule_names:
            raise ValueError(f"{path}: disabled_rules içinde bilinmeyen kural: {name}")

    known = {field.name for field in fields(Settings)}
    for name, value in data.items():
        # Yanlış yazılan ayarı sessizce atlamayız: kural eski eşikle çalışmaya devam ederdi.
        if name not in known:
            raise ValueError(f"{path}: bilinmeyen ayar: {name}")
        if type(value) is not int or value < 1:
            raise ValueError(f"{path}: {name} 1 veya daha büyük bir tam sayı olmalı")
    return Settings(**data, disabled_rules=tuple(disabled))
