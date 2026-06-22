from flask import Blueprint, jsonify, request
import logging


def create_simulator_blueprint(simulator):
    bp = Blueprint("simulator", __name__)

    @bp.route("/api/simulate", methods=["POST"])
    def simulate_attack():
        payload = request.get_json(silent=True) or {}
        attack_type = payload.get("attack_type", "port_scan")
        source_ip = payload.get("source_ip", "192.168.1.20")
        target_ip = payload.get("target_ip", "192.168.1.10")
        try:
            result = simulator.simulate(attack_type, source_ip, target_ip)
            return jsonify({"success": True, "data": result})
        except ValueError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            logging.exception("Simulation failed")
            return jsonify({"success": False, "error": "Simulation failed"}), 500

    return bp
