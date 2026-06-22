from flask import Blueprint, jsonify


def create_analytics_blueprint(traffic_analyzer):
    bp = Blueprint("analytics", __name__)

    @bp.route("/api/analytics", methods=["GET"])
    def get_analytics():
        return jsonify({"success": True, "data": traffic_analyzer.get_statistics()})

    return bp
