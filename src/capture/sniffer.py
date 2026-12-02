"""
Thread-Safe Scapy Packet Sniffer Manager for SentinelAI NIDS.

Supports:
- Real-time passive packet capture on Windows (Npcap + Npcap Loopback) and Linux/macOS
- Clean Start / Stop lifecycle controls via Scapy `AsyncSniffer`
- Interface discovery and health diagnostics
- Safe, read-only sniffing (never alters or blocks host network traffic)
"""

import logging
import shutil
import threading
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from scapy.all import AsyncSniffer, conf
from scapy.interfaces import get_working_ifaces

import config
from src.capture.packet_parser import parse_scapy_packet

logger = logging.getLogger(__name__)


class PacketSnifferManager:
    """Manages background Scapy `AsyncSniffer` instances with thread-safe Start/Stop controls."""

    def __init__(self, packet_handler: Callable[[Dict[str, Any]], None]):
        self._lock = threading.RLock()
        self.packet_handler = packet_handler
        self._sniffers: List[AsyncSniffer] = []
        self.is_running: bool = False
        self.started_at: Optional[str] = None
        self.stopped_at: Optional[str] = None
        self.active_interfaces: List[str] = []
        self.bpf_filter: Optional[str] = config.CAPTURE_BPF_FILTER
        self.captured_count: int = 0
        self.last_error: Optional[str] = None

    @staticmethod
    def list_interfaces() -> List[Dict[str, Any]]:
        """Return available working Scapy/Npcap interfaces for UI selection."""
        result: List[Dict[str, Any]] = []
        try:
            for iface in get_working_ifaces():
                name = str(getattr(iface, "name", "") or "")
                desc = str(getattr(iface, "description", "") or name)
                ip = str(getattr(iface, "ip", "") or "")
                is_loop = "loopback" in name.lower() or "loopback" in desc.lower() or ip == "127.0.0.1"
                result.append(
                    {
                        "id": name,
                        "name": desc if desc else name,
                        "ip": ip,
                        "is_loopback": is_loop,
                    }
                )
        except Exception as exc:
            logger.warning("Interface enumeration warning: %s", exc)
        return result

    @staticmethod
    def environment_capabilities() -> Dict[str, Any]:
        """Inspect packet capture capabilities (Scapy, Npcap, optional TShark)."""
        ifaces = PacketSnifferManager.list_interfaces()
        has_loopback = any(i["is_loopback"] for i in ifaces)
        tshark_path = shutil.which("tshark")
        return {
            "scapy_available": True,
            "npcap_or_libpcap_ready": len(ifaces) > 0,
            "interface_count": len(ifaces),
            "loopback_available": has_loopback,
            "tshark_available": tshark_path is not None,
            "tshark_path": tshark_path,
        }

    def _select_auto_interfaces(self) -> List[Any]:
        """Select primary active interface + Npcap Loopback Adapter (if available) for full visibility."""
        selected = []
        try:
            working = list(get_working_ifaces())
            primary = None
            loopback = None

            for iface in working:
                desc = f"{getattr(iface, 'name', '')} {getattr(iface, 'description', '')}".lower()
                ip = str(getattr(iface, "ip", "") or "")
                if "loopback" in desc or ip == "127.0.0.1":
                    if loopback is None:
                        loopback = iface
                elif ip and not ip.startswith("169.254.") and ip != "0.0.0.0":
                    if primary is None:
                        primary = iface

            if primary is not None:
                selected.append(primary)
            if loopback is not None and loopback not in selected:
                selected.append(loopback)

            if not selected and conf.iface is not None:
                selected.append(conf.iface)
        except Exception as exc:
            logger.warning("Auto-interface selection fallback: %s", exc)
            if conf.iface is not None:
                selected = [conf.iface]
        return selected

    def _resolve_interface(self, requested: Optional[str]) -> List[Any]:
        if not requested or requested.upper() in ("AUTO", "ALL", "DEFAULT"):
            return self._select_auto_interfaces()

        req_lower = requested.strip().lower()
        for iface in get_working_ifaces():
            name = str(getattr(iface, "name", "") or "")
            desc = str(getattr(iface, "description", "") or "")
            if req_lower in (name.lower(), desc.lower()) or req_lower in desc.lower():
                return [iface]
        return [requested]

    def _on_raw_packet(self, raw_pkt: Any) -> None:
        if not self.is_running:
            return
        parsed = parse_scapy_packet(raw_pkt)
        if not parsed:
            return

        # Ignore the Flask dashboard's own localhost polling traffic on config.PORT
        # so polling /api/overview doesn't create artificial self-traffic clutter
        sport = parsed.get("src_port")
        dport = parsed.get("dst_port")
        if (sport == config.PORT or dport == config.PORT) and parsed.get("src_ip") in ("127.0.0.1", "::1"):
            return

        self.captured_count += 1
        try:
            self.packet_handler(parsed)
        except Exception as exc:
            logger.debug("Packet handler error: %s", exc)

    def start(self, interface: Optional[str] = None, bpf_filter: Optional[str] = None) -> Dict[str, Any]:
        """Start background passive packet capture."""
        with self._lock:
            if self.is_running:
                return self.status()

            self.last_error = None
            targets = self._resolve_interface(interface or config.CAPTURE_INTERFACE)
            effective_filter = (
                bpf_filter.strip()
                if bpf_filter is not None and bpf_filter.strip() != ""
                else None
            )
            self.bpf_filter = effective_filter

            if not targets:
                self.last_error = "No working network capture interface found. Ensure Npcap/libpcap is installed."
                raise RuntimeError(self.last_error)

            started_sniffers: List[AsyncSniffer] = []
            started_names: List[str] = []

            for iface_obj in targets:
                iface_label = str(getattr(iface_obj, "description", None) or getattr(iface_obj, "name", iface_obj))
                try:
                    sniffer = AsyncSniffer(
                        iface=iface_obj,
                        filter=effective_filter,
                        prn=self._on_raw_packet,
                        store=False,
                    )
                    sniffer.start()
                    started_sniffers.append(sniffer)
                    started_names.append(iface_label)
                except Exception as exc:
                    logger.warning("Filter sniff failed on %s (%s); retrying unfiltered.", iface_label, exc)
                    try:
                        sniffer = AsyncSniffer(
                            iface=iface_obj,
                            prn=self._on_raw_packet,
                            store=False,
                        )
                        sniffer.start()
                        started_sniffers.append(sniffer)
                        started_names.append(iface_label)
                    except Exception as inner_exc:
                        logger.error("Could not start sniffer on %s: %s", iface_label, inner_exc)
                        self.last_error = str(inner_exc)

            if not started_sniffers:
                raise RuntimeError(
                    self.last_error
                    or "Unable to start packet capture. Run terminal with Npcap enabled or check interface permissions."
                )

            self._sniffers = started_sniffers
            self.active_interfaces = started_names
            self.is_running = True
            self.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self.stopped_at = None
            logger.info("Packet monitoring started on: %s", ", ".join(started_names))
            return self.status()

    def stop(self) -> Dict[str, Any]:
        """Stop all active background `AsyncSniffer` threads cleanly."""
        with self._lock:
            self.is_running = False
            sniffers = list(self._sniffers)
            self._sniffers.clear()

        for sniffer in sniffers:
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop(join=True)
            except Exception as exc:
                logger.debug("Sniffer stop notice: %s", exc)

        # Brief settle pause to guarantee in-flight callbacks complete
        time.sleep(0.15)
        with self._lock:
            self.stopped_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            logger.info("Packet monitoring stopped. Total packets captured in session: %d", self.captured_count)
            return self.status()

    def status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "is_running": self.is_running,
                "status_text": "ACTIVE" if self.is_running else "STOPPED",
                "active_interfaces": list(self.active_interfaces),
                "bpf_filter": self.bpf_filter or "none (all IP packets)",
                "started_at": self.started_at,
                "stopped_at": self.stopped_at,
                "session_captured_packets": self.captured_count,
                "last_error": self.last_error,
            }
