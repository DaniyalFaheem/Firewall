import tempfile
import unittest
from pathlib import Path

from app import create_app


class TestConfig:
    TESTING = True
    APP_NAME = "test"
    HOST = "127.0.0.1"
    PORT = 8000
    DEBUG = False
    SECRET_KEY = "test"
    LOG_DIR = Path(tempfile.gettempdir()) / "firewall-test-logs"
    DB_PATH = str(Path(tempfile.gettempdir()) / "firewall-test.db")
    THREAT_DB_DIR = Path(__file__).resolve().parents[1] / "database"
    MALICIOUS_IPS_FILE = THREAT_DB_DIR / "malicious_ips.json"
    THREAT_PATTERNS_FILE = THREAT_DB_DIR / "threat_patterns.json"
    PORT_PROFILES_FILE = THREAT_DB_DIR / "port_profiles.json"
    MAX_RECENT_PACKETS = 100
    MAX_ALERTS = 100


class FirewallApiTests(unittest.TestCase):
    def setUp(self):
        db_path = Path(TestConfig.DB_PATH)
        if db_path.exists():
            db_path.unlink()
        self.app = create_app(TestConfig)
        self.client = self.app.test_client()

    def tearDown(self):
        db_path = Path(TestConfig.DB_PATH)
        if db_path.exists():
            db_path.unlink()

    def test_rule_crud_and_analytics(self):
        create = self.client.post(
            "/api/rules",
            json={"name": "Block SSH", "protocol": "tcp", "port_start": 22, "port_end": 22, "action": "block"},
        )
        self.assertEqual(create.status_code, 201)
        rule_id = create.get_json()["data"]["id"]

        rules = self.client.get("/api/rules")
        self.assertTrue(rules.get_json()["success"])

        update = self.client.put(f"/api/rules/{rule_id}", json={"name": "Block SSH Updated"})
        self.assertEqual(update.status_code, 200)

        analytics = self.client.get("/api/analytics")
        self.assertEqual(analytics.status_code, 200)

        delete = self.client.delete(f"/api/rules/{rule_id}")
        self.assertEqual(delete.status_code, 200)

    def test_simulation_endpoint(self):
        response = self.client.post("/api/simulate", json={"attack_type": "port_scan"})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.get_json()["data"]["packets_generated"] > 0)


if __name__ == "__main__":
    unittest.main()
