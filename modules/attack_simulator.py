import random
import time
from typing import Callable, Dict, List


class AttackSimulator:
    def __init__(self, event_callback: Callable[[Dict], None]):
        self.event_callback = event_callback

    def _emit(self, packets: List[Dict]):
        for packet in packets:
            self.event_callback(packet)
            time.sleep(0.01)

    def simulate(self, attack_type: str, source_ip: str = "192.168.1.20", target_ip: str = "192.168.1.10"):
        attack_type = (attack_type or "port_scan").lower()
        if attack_type == "port_scan":
            packets = [
                {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "src_ip": source_ip,
                    "dst_ip": target_ip,
                    "src_port": random.randint(1000, 65000),
                    "dst_port": port,
                    "protocol": "tcp",
                }
                for port in range(1, 80)
            ]
        elif attack_type == "ddos":
            packets = [
                {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "src_ip": source_ip,
                    "dst_ip": target_ip,
                    "src_port": random.randint(1000, 65000),
                    "dst_port": 80,
                    "protocol": "tcp",
                }
                for _ in range(300)
            ]
        elif attack_type == "bruteforce":
            packets = [
                {
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "src_ip": source_ip,
                    "dst_ip": target_ip,
                    "src_port": random.randint(1000, 65000),
                    "dst_port": 22,
                    "protocol": "tcp",
                }
                for _ in range(80)
            ]
        else:
            raise ValueError(
                f"Unsupported attack type '{attack_type}'. Supported types: port_scan, ddos, bruteforce"
            )

        self._emit(packets)
        return {"attack_type": attack_type, "packets_generated": len(packets)}
