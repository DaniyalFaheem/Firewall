from flask import Blueprint, jsonify, request


def create_traffic_blueprint(db, recent_packets):
    bp = Blueprint("traffic", __name__)

    @bp.route("/api/traffic", methods=["GET"])
    def get_traffic():
        history = request.args.get("history", "false").lower() == "true"
        if history:
            rows = db.fetch_all("SELECT * FROM traffic_logs ORDER BY id DESC LIMIT 500")
            return jsonify({"success": True, "data": rows})
        return jsonify({"success": True, "data": list(recent_packets)})

    return bp
