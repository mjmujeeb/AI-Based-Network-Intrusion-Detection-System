"""
Packet Parsing Module for SentinelAI NIDS.

Adapted and enhanced from MIT-licensed ARGUS (sniffer/packet_parser.py)
and Priyanshu-Ku/NIDS-ML (src/realtime_detection.py).
Extracts structured protocol headers from Scapy packets (IPv4, IPv6, TCP, UDP, ICMP, ARP)
including Windows Npcap Loopback frames (which may lack an Ethernet header).
"""

from datetime import datetime
from typing import Any, Dict, Optional

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw


def parse_scapy_packet(packet: Any) -> Optional[Dict[str, Any]]:
    """Convert a raw Scapy packet into a normalized dictionary for flow & rule analysis."""
    try:
        pkt_time = float(getattr(packet, "time", datetime.now().timestamp()))
    except Exception:
        pkt_time = datetime.now().timestamp()

    iso_ts = datetime.fromtimestamp(pkt_time).strftime("%Y-%m-%d %H:%M:%S")

    parsed: Dict[str, Any] = {
        "epoch": pkt_time,
        "timestamp": iso_ts,
        "src_mac": None,
        "dst_mac": None,
        "src_ip": None,
        "dst_ip": None,
        "protocol": "OTHER",
        "protocol_num": 0,
        "src_port": None,
        "dst_port": None,
        "tcp_flags": "",
        "icmp_type": None,
        "packet_length": len(packet),
        "payload_size": len(packet[Raw].load) if packet.haslayer(Raw) else 0,
    }

    if packet.haslayer(Ether):
        parsed["src_mac"] = packet[Ether].src
        parsed["dst_mac"] = packet[Ether].dst

    if packet.haslayer(IP):
        parsed["src_ip"] = packet[IP].src
        parsed["dst_ip"] = packet[IP].dst
        parsed["protocol_num"] = int(packet[IP].proto)
    elif packet.haslayer(IPv6):
        parsed["src_ip"] = packet[IPv6].src
        parsed["dst_ip"] = packet[IPv6].dst
        parsed["protocol_num"] = int(packet[IPv6].nh)
    elif packet.haslayer(ARP):
        parsed["protocol"] = "ARP"
        parsed["src_ip"] = packet[ARP].psrc
        parsed["dst_ip"] = packet[ARP].pdst
        parsed["src_mac"] = packet[ARP].hwsrc
        parsed["dst_mac"] = packet[ARP].hwdst
        return parsed
    else:
        return None

    if packet.haslayer(TCP):
        parsed["protocol"] = "TCP"
        parsed["protocol_num"] = 6
        parsed["src_port"] = int(packet[TCP].sport)
        parsed["dst_port"] = int(packet[TCP].dport)
        parsed["tcp_flags"] = str(packet[TCP].flags)
    elif packet.haslayer(UDP):
        parsed["protocol"] = "UDP"
        parsed["protocol_num"] = 17
        parsed["src_port"] = int(packet[UDP].sport)
        parsed["dst_port"] = int(packet[UDP].dport)
    elif packet.haslayer(ICMP):
        parsed["protocol"] = "ICMP"
        parsed["protocol_num"] = 1
        parsed["icmp_type"] = int(packet[ICMP].type)

    return parsed
