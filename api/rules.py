from flask import Blueprint, jsonify, request
import logging
from modules.rule_manager import RuleValidationError


def create_rules_blueprint(rule_manager):
    bp = Blueprint("rules", __name__)

    @bp.route("/api/rules", methods=["GET"])
    def get_rules():
        return jsonify({"success": True, "data": rule_manager.get_rules()})

    @bp.route("/api/rules", methods=["POST"])
    def create_rule():
        payload = request.get_json(silent=True) or {}
        try:
            rule = rule_manager.create_rule(payload)
            return jsonify({"success": True, "data": rule}), 201
        except RuleValidationError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            logging.exception("Failed to create rule")
            return jsonify({"success": False, "error": "Failed to create rule"}), 500

    @bp.route("/api/rules/<int:rule_id>", methods=["PUT"])
    def update_rule(rule_id: int):
        payload = request.get_json(silent=True) or {}
        try:
            rule = rule_manager.update_rule(rule_id, payload)
            if not rule:
                return jsonify({"success": False, "error": "Rule not found"}), 404
            return jsonify({"success": True, "data": rule})
        except RuleValidationError as exc:
            return jsonify({"success": False, "error": str(exc)}), 400
        except Exception:
            logging.exception("Failed to update rule")
            return jsonify({"success": False, "error": "Failed to update rule"}), 500

    @bp.route("/api/rules/<int:rule_id>", methods=["DELETE"])
    def delete_rule(rule_id: int):
        if not rule_manager.delete_rule(rule_id):
            return jsonify({"success": False, "error": "Rule not found"}), 404
        return jsonify({"success": True, "message": "Rule deleted"})

    return bp
