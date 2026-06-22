from flask import Blueprint, jsonify


def create_alerts_blueprint(db):
    bp = Blueprint("alerts", __name__)

    @bp.route("/api/alerts", methods=["GET"])
    def get_alerts():
        rows = db.fetch_all("SELECT * FROM alerts ORDER BY id DESC LIMIT 500")
        return jsonify({"success": True, "data": rows})

    @bp.route("/api/alerts", methods=["POST"])
    def clear_alerts():
        db.execute("DELETE FROM alerts")
        return jsonify({"success": True, "message": "Alerts cleared"})

    return bp
