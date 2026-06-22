import json
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, List


class ThreatDetector:
    def __init__(self, malicious_ips_file: Path, threat_patterns_file: Path, port_profiles_file: Path):
        self.malicious_ips = self._load_json(malicious_ips_file, {}).get("ips", [])
        self.threat_patterns = self._load_json(threat_patterns_file, {}).get("patterns", [])
        self.port_profiles = self._load_json(port_profiles_file, {})
        self.sensitive_ports = {
            int(port) for port in self.port_profiles.get("sensitive_ports", []) if str(port).isdigit()
        }
        self.source_ports: Dict[str, Deque[int]] = defaultdict(lambda: deque(maxlen=200))
        self.source_timestamps: Dict[str, Deque[float]] = defaultdict(lambda: deque(maxlen=500))

    def _load_json(self, path: Path, default: Dict[str, Any]) -> Dict[str, Any]:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except Exception:
            return default

    def analyze_packet(self, packet: Dict[str, Any]) -> Dict[str, Any]:
        src_ip = packet.get("src_ip")
        dst_port = packet.get("dst_port")
        protocol = packet.get("protocol", "unknown")
        now = time.time()
        score = 0.0
        alerts: List[Dict[str, Any]] = []

        if src_ip in self.malicious_ips:
            score += 70
            alerts.append({
                "alert_type": "known_bad_ip",
                "severity": "high",
                "source_ip": src_ip,
                "description": f"Source IP {src_ip} is in local malicious database",
                "action_taken": "flagged",
            })

        if src_ip:
            self.source_timestamps[src_ip].append(now)
            if dst_port is not None:
                self.source_ports[src_ip].append(dst_port)

            recent = [t for t in self.source_timestamps[src_ip] if now - t <= 5]
            if len(recent) > 100:
                score += 40
                alerts.append({
                    "alert_type": "ddos_pattern",
                    "severity": "critical",
                    "source_ip": src_ip,
                    "description": f"High packet burst from {src_ip} detected",
                    "action_taken": "rate-limited",
                })

            unique_recent_ports = len(set(list(self.source_ports[src_ip])[-25:]))
            if unique_recent_ports >= 15:
                score += 35
                alerts.append({
                    "alert_type": "port_scan",
                    "severity": "medium",
                    "source_ip": src_ip,
                    "description": f"Port scanning behavior detected from {src_ip}",
                    "action_taken": "monitored",
                })

        if protocol == "tcp" and dst_port in {22, 3389} and src_ip:
            recent = [t for t in self.source_timestamps[src_ip] if now - t <= 10]
            if len(recent) >= 20:
                score += 30
                alerts.append({
                    "alert_type": "bruteforce",
                    "severity": "high",
                    "source_ip": src_ip,
                    "description": f"Brute-force style access attempts from {src_ip}",
                    "action_taken": "flagged",
                })

        if dst_port is not None:
            try:
                if int(dst_port) in self.sensitive_ports:
                    score += 5
            except (TypeError, ValueError):
                pass

        return {"threat_score": min(score, 100.0), "alerts": alerts}
