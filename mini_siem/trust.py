"""Güvenilen IP'lerin (ör. kendi tarama sunucun) uyarılarını ayıklar."""

from ipaddress import IPv4Network, IPv6Network, ip_address, ip_network

from .models import Alert

Network = IPv4Network | IPv6Network


def parse_network(text: str) -> Network:
    """Tek IP (192.0.2.10) veya ağ (192.0.2.0/24) yazımını çözer; hatalıysa ValueError fırlatır."""
    return ip_network(text, strict=False)


def is_trusted(ip: str, trusted: list[Network]) -> bool:
    return any(ip_address(ip) in network for network in trusted)


def split_trusted(alerts: list[Alert], trusted: list[Network]) -> tuple[list[Alert], int]:
    """Gösterilecek uyarıları ve gizlenen uyarı sayısını döndürür.

    Birden çok IP'li uyarı ancak IP'lerin hepsi güvenilirse gizlenir.
    Kritik uyarılar hiç gizlenmez: güvenilen bir makine de ele geçirilebilir.
    """
    shown = [
        alert
        for alert in alerts
        if alert.severity == "critical" or not all(is_trusted(ip, trusted) for ip in alert.ips)
    ]
    return shown, len(alerts) - len(shown)
