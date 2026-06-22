from ipaddress import ip_address
from typing import Any, Dict, List, Optional, Tuple


class RuleValidationError(ValueError):
    pass


class RuleManager:
    def __init__(self, db):
        self.db = db

    def _validate_ip(self, ip_value: Optional[str], field_name: str):
        if ip_value in (None, "", "any"):
            return None
        try:
            ip_address(ip_value)
        except ValueError as exc:
            raise RuleValidationError(f"Invalid {field_name}: {ip_value} - {str(exc)}") from exc
        return ip_value

    def _validate_port(self, value: Optional[int], field_name: str) -> Optional[int]:
        if value in (None, ""):
            return None
        value = int(value)
        if not (0 <= value <= 65535):
            raise RuleValidationError(f"Invalid {field_name}: {value}")
        return value

    def validate_rule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        name = (payload.get("name") or "").strip()
        if not name:
            raise RuleValidationError("Rule name is required")

        protocol = (payload.get("protocol") or "any").lower()
        if protocol not in {"any", "tcp", "udp", "icmp"}:
            raise RuleValidationError("Unsupported protocol")

        action = (payload.get("action") or "allow").lower()
        if action not in {"allow", "block"}:
            raise RuleValidationError("Action must be allow or block")

        direction = (payload.get("direction") or "any").lower()
        if direction not in {"any", "in", "out"}:
            raise RuleValidationError("Direction must be any, in, or out")

        port_start = self._validate_port(payload.get("port_start"), "port_start")
        port_end = self._validate_port(payload.get("port_end"), "port_end")
        if port_start is not None and port_end is not None and port_start > port_end:
            raise RuleValidationError("port_start must be <= port_end")

        return {
            "name": name,
            "enabled": 1 if bool(payload.get("enabled", True)) else 0,
            "priority": int(payload.get("priority", 100)),
            "direction": direction,
            "src_ip": self._validate_ip(payload.get("src_ip"), "src_ip"),
            "dst_ip": self._validate_ip(payload.get("dst_ip"), "dst_ip"),
            "port_start": port_start,
            "port_end": port_end,
            "protocol": protocol,
            "action": action,
            "logging": 1 if bool(payload.get("logging", True)) else 0,
        }

    def get_rules(self) -> List[Dict[str, Any]]:
        return self.db.fetch_all("SELECT * FROM rules ORDER BY priority ASC, id ASC")

    def create_rule(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        data = self.validate_rule(payload)
        row_id = self.db.execute(
            """
            INSERT INTO rules(name, enabled, priority, direction, src_ip, dst_ip, port_start, port_end, protocol, action, logging)
            VALUES (:name, :enabled, :priority, :direction, :src_ip, :dst_ip, :port_start, :port_end, :protocol, :action, :logging)
            """,
            data,
        )
        return self.db.fetch_one("SELECT * FROM rules WHERE id = ?", (row_id,))

    def update_rule(self, rule_id: int, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        existing = self.db.fetch_one("SELECT * FROM rules WHERE id = ?", (rule_id,))
        if not existing:
            return None
        merged = {**existing, **payload}
        data = self.validate_rule(merged)
        data["id"] = rule_id
        self.db.execute(
            """
            UPDATE rules
            SET name=:name, enabled=:enabled, priority=:priority, direction=:direction,
                src_ip=:src_ip, dst_ip=:dst_ip, port_start=:port_start, port_end=:port_end,
                protocol=:protocol, action=:action, logging=:logging
            WHERE id=:id
            """,
            data,
        )
        return self.db.fetch_one("SELECT * FROM rules WHERE id = ?", (rule_id,))

    def delete_rule(self, rule_id: int) -> bool:
        existing = self.db.fetch_one("SELECT id FROM rules WHERE id = ?", (rule_id,))
        if not existing:
            return False
        self.db.execute("DELETE FROM rules WHERE id = ?", (rule_id,))
        return True

    def evaluate_packet(self, packet: Dict[str, Any]) -> Tuple[str, Optional[int]]:
        for rule in self.get_rules():
            if not rule["enabled"]:
                continue
            if rule["protocol"] != "any" and packet.get("protocol") != rule["protocol"]:
                continue
            if rule["src_ip"] and packet.get("src_ip") != rule["src_ip"]:
                continue
            if rule["dst_ip"] and packet.get("dst_ip") != rule["dst_ip"]:
                continue
            packet_port = packet.get("dst_port")
            if rule["port_start"] is not None and packet_port is not None and packet_port < rule["port_start"]:
                continue
            if rule["port_end"] is not None and packet_port is not None and packet_port > rule["port_end"]:
                continue
            return rule["action"], rule["id"]
        return "allow", None
