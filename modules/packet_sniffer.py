import random
import threading
import time
from typing import Callable, Dict, Optional


class PacketSniffer:
    def __init__(self):
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._callback: Optional[Callable[[Dict], None]] = None

    def _simulate_packets(self):
        sample_ips = ["192.168.1.20", "192.168.1.30", "10.0.0.7"]
        while self._running:
            packet = {
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "src_ip": random.choice(sample_ips),
                "dst_ip": "192.168.1.10",
                "src_port": random.randint(1000, 65000),
                "dst_port": random.choice([22, 80, 443, 8080, 3306]),
                "protocol": random.choice(["tcp", "udp", "icmp"]),
            }
            if self._callback:
                self._callback(packet)
            time.sleep(1)

    def start(self, callback: Callable[[Dict], None]):
        if self._running:
            return
        self._callback = callback
        self._running = True
        self._thread = threading.Thread(target=self._simulate_packets, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2)
