from collections import Counter
from typing import Any, Dict


class TrafficAnalyzer:
    def __init__(self, db):
        self.db = db

    def get_statistics(self) -> Dict[str, Any]:
        rows = self.db.fetch_all("SELECT protocol, action, threat_score FROM traffic_logs ORDER BY id DESC LIMIT 1000")
        protocol_counts = Counter((row.get("protocol") or "unknown") for row in rows)
        action_counts = Counter((row.get("action") or "unknown") for row in rows)
        avg_score = round(sum(float(r.get("threat_score") or 0) for r in rows) / max(len(rows), 1), 2)

        return {
            "total_packets": len(rows),
            "protocol_breakdown": dict(protocol_counts),
            "action_breakdown": dict(action_counts),
            "avg_threat_score": avg_score,
            "recent_alerts": self.db.fetch_all("SELECT * FROM alerts ORDER BY id DESC LIMIT 50"),
        }
