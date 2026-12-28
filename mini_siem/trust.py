"""Güvenilen IP'lerin (ör. kendi tarama sunucun) uyarılarını ayıklar."""

from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

from .models import Alert

Network = IPv4Network | IPv6Network


def parse_network(text: str) -> Network:
    """Tek IP (192.0.2.10) veya ağ (192.0.2.0/24) yazımını çözer; hatalıysa ValueError fırlatır."""
    return ip_network(text, strict=False)


def split_trusted(alerts: list[Alert], trusted: list[Network]) -> tuple[list[Alert], int]:
    """Gösterilecek uyarıları ve gizlenen uyarı sayısını döndürür.

    Kritik uyarılar hiç gizlenmez: güvenilen bir makine de ele geçirilebilir.
    """
    shown = [
        alert
        for alert in alerts
        if alert.severity == "critical" or not any(ip_address(alert.ip) in network for network in trusted)
    ]
    return shown, len(alerts) - len(shown)
