"""
modules/detector.py
Simple rule-based threat detection for the Smart Network Packet Analyzer.

Detects three common patterns from a single source IP:
  1. Port scan   - many distinct destination ports in a short window
  2. SYN flood   - many TCP SYN packets in a short window
  3. ICMP flood  - many ICMP packets in a short window

Thresholds are deliberately low so you can trigger them on your own lab
network for testing. Tune them for real networks to reduce false positives.
"""

import logging
import os
import time
from collections import defaultdict, deque

from scapy.all import ICMP, IP, TCP, UDP

LOG_DIR = "logs"
os.makedirs(LOG_DIR, exist_ok=True)

alert_logger = logging.getLogger("threat_alerts")
alert_logger.setLevel(logging.INFO)
if not alert_logger.handlers:
    handler = logging.FileHandler(os.path.join(LOG_DIR, "alerts.log"))
    handler.setFormatter(logging.Formatter("%(asctime)s | %(message)s"))
    alert_logger.addHandler(handler)


class ThreatDetector:
    def __init__(
        self,
        port_scan_ports=15,      # distinct ports from one source...
        port_scan_window=10,     # ...within this many seconds
        syn_flood_count=100,     # SYN packets from one source...
        syn_flood_window=5,      # ...within this many seconds
        icmp_flood_count=50,     # ICMP packets from one source...
        icmp_flood_window=5,     # ...within this many seconds
        alert_cooldown=30,       # seconds before repeating the same alert
    ):
        self.port_scan_ports = port_scan_ports
        self.port_scan_window = port_scan_window
        self.syn_flood_count = syn_flood_count
        self.syn_flood_window = syn_flood_window
        self.icmp_flood_count = icmp_flood_count
        self.icmp_flood_window = icmp_flood_window
        self.alert_cooldown = alert_cooldown

        self._ports = defaultdict(deque)   # src -> deque[(timestamp, dport)]
        self._syns = defaultdict(deque)    # src -> deque[timestamp]
        self._icmps = defaultdict(deque)   # src -> deque[timestamp]
        self._last_alert = {}              # (type, src) -> timestamp

    @staticmethod
    def _prune(dq, now, window, key=lambda x: x):
        while dq and now - key(dq[0]) > window:
            dq.popleft()

    def _raise(self, kind, src, message, now):
        """Return an alert string unless the same alert fired recently."""
        last = self._last_alert.get((kind, src), 0)
        if now - last < self.alert_cooldown:
            return None
        self._last_alert[(kind, src)] = now
        alert = f"[ALERT] {kind} | source {src} | {message}"
        alert_logger.info(alert)
        return alert

    def inspect(self, packet):
        """Inspect one Scapy packet. Returns a list of alert strings (may be empty)."""
        alerts = []
        if IP not in packet:
            return alerts

        now = time.time()
        src = packet[IP].src

        # ---- Port scan (TCP or UDP) ----
        if TCP in packet or UDP in packet:
            layer = packet[TCP] if TCP in packet else packet[UDP]
            dq = self._ports[src]
            dq.append((now, layer.dport))
            self._prune(dq, now, self.port_scan_window, key=lambda x: x[0])
            distinct_ports = {p for _, p in dq}
            if len(distinct_ports) >= self.port_scan_ports:
                a = self._raise(
                    "PORT SCAN", src,
                    f"{len(distinct_ports)} distinct ports in {self.port_scan_window}s",
                    now,
                )
                if a:
                    alerts.append(a)

        # ---- SYN flood (SYN set, ACK not set) ----
        if TCP in packet:
            flags = int(packet[TCP].flags)
            is_syn = bool(flags & 0x02) and not (flags & 0x10)
            if is_syn:
                dq = self._syns[src]
                dq.append(now)
                self._prune(dq, now, self.syn_flood_window)
                if len(dq) >= self.syn_flood_count:
                    a = self._raise(
                        "SYN FLOOD", src,
                        f"{len(dq)} SYN packets in {self.syn_flood_window}s",
                        now,
                    )
                    if a:
                        alerts.append(a)

        # ---- ICMP flood ----
        if ICMP in packet:
            dq = self._icmps[src]
            dq.append(now)
            self._prune(dq, now, self.icmp_flood_window)
            if len(dq) >= self.icmp_flood_count:
                a = self._raise(
                    "ICMP FLOOD", src,
                    f"{len(dq)} ICMP packets in {self.icmp_flood_window}s",
                    now,
                )
                if a:
                    alerts.append(a)

        return alerts