import json
import logging
import signal
from collections import deque
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

try:
    from flask_socketio import SocketIO
except Exception:  # pragma: no cover
    SocketIO = None

from api.alerts import create_alerts_blueprint
from api.analytics import create_analytics_blueprint
from api.rules import create_rules_blueprint
from api.simulator import create_simulator_blueprint
from api.traffic import create_traffic_blueprint
from config import Config
from modules.attack_simulator import AttackSimulator
from modules.database import DatabaseManager
from modules.packet_sniffer import PacketSniffer
from modules.rule_manager import RuleManager
from modules.threat_detector import ThreatDetector
from modules.traffic_analyzer import TrafficAnalyzer


class DummySocket:
    def emit(self, *_args, **_kwargs):
        return None

    def run(self, app, host, port, debug=False):
        app.run(host=host, port=port, debug=debug)


def create_app(config_object=Config):
    app = Flask(__name__, static_folder="frontend", static_url_path="/frontend")
    app.config.from_object(config_object)

    Path(app.config["LOG_DIR"]).mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=str(Path(app.config["LOG_DIR"]) / "firewall.log"),
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )

    db = DatabaseManager(app.config["DB_PATH"])
    db.init_schema()

    rule_manager = RuleManager(db)
    detector = ThreatDetector(
        Path(app.config["MALICIOUS_IPS_FILE"]),
        Path(app.config["THREAT_PATTERNS_FILE"]),
        Path(app.config["PORT_PROFILES_FILE"]),
    )
    analyzer = TrafficAnalyzer(db)
    recent_packets = deque(maxlen=app.config["MAX_RECENT_PACKETS"])

    socket = SocketIO(app, cors_allowed_origins="*") if SocketIO else DummySocket()

    def process_packet(packet):
        try:
            decision, rule_id = rule_manager.evaluate_packet(packet)
            threat_data = detector.analyze_packet(packet)

            row_data = {
                "src_ip": packet.get("src_ip"),
                "dst_ip": packet.get("dst_ip"),
                "src_port": packet.get("src_port"),
                "dst_port": packet.get("dst_port"),
                "protocol": packet.get("protocol"),
                "action": decision,
                "rule_id": rule_id,
                "threat_score": threat_data["threat_score"],
            }
            db.execute(
                """
                INSERT INTO traffic_logs(src_ip, dst_ip, src_port, dst_port, protocol, action, rule_id, threat_score)
                VALUES (:src_ip, :dst_ip, :src_port, :dst_port, :protocol, :action, :rule_id, :threat_score)
                """,
                row_data,
            )

            packet_view = {**packet, **row_data}
            recent_packets.appendleft(packet_view)
            socket.emit("packet_update", packet_view)

            for alert in threat_data["alerts"]:
                db.execute(
                    """
                    INSERT INTO alerts(alert_type, severity, source_ip, description, action_taken)
                    VALUES (:alert_type, :severity, :source_ip, :description, :action_taken)
                    """,
                    alert,
                )
                socket.emit("alert", alert)
        except Exception as exc:  # pragma: no cover
            logging.exception("Packet processing failed: %s", exc)

    sniffer = PacketSniffer()
    simulator = AttackSimulator(process_packet)

    app.register_blueprint(create_rules_blueprint(rule_manager))
    app.register_blueprint(create_traffic_blueprint(db, recent_packets))
    app.register_blueprint(create_alerts_blueprint(db))
    app.register_blueprint(create_simulator_blueprint(simulator))
    app.register_blueprint(create_analytics_blueprint(analyzer))

    @app.route("/api/settings", methods=["GET", "POST"])
    def settings():
        if request.method == "GET":
            row = db.fetch_one("SELECT data, updated_at FROM settings WHERE id = 1") or {"data": "{}"}
            data = json.loads(row.get("data", "{}"))
            return jsonify({"success": True, "data": data, "updated_at": row.get("updated_at")})

        payload = request.get_json(silent=True) or {}
        db.execute("UPDATE settings SET data = ?, updated_at = CURRENT_TIMESTAMP WHERE id = 1", (json.dumps(payload),))
        return jsonify({"success": True, "message": "Settings updated", "data": payload})

    @app.route("/api/logs", methods=["GET", "POST"])
    def logs():
        if request.method == "POST":
            return jsonify({"success": True, "data": db.export_logs()})
        rows = db.fetch_all("SELECT * FROM traffic_logs ORDER BY id DESC LIMIT 500")
        return jsonify({"success": True, "data": rows})

    @app.route("/")
    def index():
        return send_from_directory("frontend", "index.html")

    @app.route("/pages/<path:filename>")
    def pages(filename):
        return send_from_directory("frontend/pages", filename)

    @app.errorhandler(404)
    def not_found(_):
        return jsonify({"success": False, "error": "Not found"}), 404

    @app.errorhandler(500)
    def server_error(_):
        return jsonify({"success": False, "error": "Internal server error"}), 500

    def shutdown_handler(_sig, _frame):
        sniffer.stop()

    signal.signal(signal.SIGINT, shutdown_handler)
    signal.signal(signal.SIGTERM, shutdown_handler)

    app.firewall = {
        "db": db,
        "socket": socket,
        "sniffer": sniffer,
        "simulator": simulator,
    }

    return app


if __name__ == "__main__":
    app = create_app()
    app.firewall["sniffer"].start(lambda pkt: app.firewall["simulator"].event_callback(pkt))
    app.firewall["socket"].run(app, host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
