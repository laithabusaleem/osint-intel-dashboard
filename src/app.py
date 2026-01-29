from flask import Flask, jsonify, request
from src.config import DATABASE_URL, DEBUG, SECRET_KEY
from src.models import db
from src.db import OSINTDatabase


def create_app():
    """Create Flask application."""
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URL
    app.config["SECRET_KEY"] = SECRET_KEY
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
    app.config["JSON_SORT_KEYS"] = False

    db.init_app(app)

    with app.app_context():
        db.create_all()

    # API Routes
    @app.route("/", methods=["GET"])
    def index():
        return jsonify({"message": "OSINT Intelligence Dashboard API", "version": "1.0"})

    @app.route("/api/ips", methods=["GET"])
    def get_ips():
        """List or search IPs."""
        query = request.args.get("query")
        limit = request.args.get("limit", 50, type=int)
        results = OSINTDatabase.search_ips(query, limit)
        return jsonify(
            {"results": [ip.to_dict() for ip in results], "count": len(results)}
        )

    @app.route("/api/ip/<ip>", methods=["GET"])
    def get_ip(ip):
        """Get specific IP details."""
        result = OSINTDatabase.get_ip(ip)
        if not result:
            return jsonify({"error": "IP not found"}), 404
        return jsonify(result.to_dict())

    @app.route("/api/domains", methods=["GET"])
    def get_domains():
        """List or search domains."""
        query = request.args.get("query")
        limit = request.args.get("limit", 50, type=int)
        results = OSINTDatabase.search_domains(query, limit)
        return jsonify(
            {"results": [d.to_dict() for d in results], "count": len(results)}
        )

    @app.route("/api/domain/<domain>", methods=["GET"])
    def get_domain(domain):
        """Get specific domain details."""
        result = OSINTDatabase.get_domain(domain)
        if not result:
            return jsonify({"error": "Domain not found"}), 404
        return jsonify(result.to_dict())

    @app.route("/api/actors", methods=["GET"])
    def get_actors():
        """List or search threat actors."""
        query = request.args.get("query")
        limit = request.args.get("limit", 50, type=int)
        results = OSINTDatabase.search_actors(query, limit)
        return jsonify(
            {"results": [a.to_dict() for a in results], "count": len(results)}
        )

    @app.route("/api/actor/<actor>", methods=["GET"])
    def get_actor(actor):
        """Get specific threat actor details."""
        result = OSINTDatabase.get_actor(actor)
        if not result:
            return jsonify({"error": "Actor not found"}), 404
        return jsonify(result.to_dict())

    @app.route("/api/ip", methods=["POST"])
    def add_ip():
        """Add new IP."""
        data = request.get_json()
        if not data or "ip" not in data:
            return jsonify({"error": "IP address required"}), 400
        try:
            result = OSINTDatabase.add_ip(
                ip=data["ip"],
                geolocation=data.get("geolocation"),
                asn=data.get("asn"),
                reverse_dns=data.get("reverse_dns"),
                tags=",".join(data.get("tags", [])) if data.get("tags") else None,
                notes=data.get("notes"),
            )
            return jsonify(result.to_dict()), 201
        except Exception as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/api/domain", methods=["POST"])
    def add_domain():
        """Add new domain."""
        data = request.get_json()
        if not data or "domain" not in data:
            return jsonify({"error": "Domain name required"}), 400
        try:
            result = OSINTDatabase.add_domain(
                domain=data["domain"],
                registered_date=data.get("registered_date"),
                registrar=data.get("registrar"),
                name_servers=",".join(data.get("name_servers", []))
                if data.get("name_servers")
                else None,
                tags=",".join(data.get("tags", [])) if data.get("tags") else None,
                notes=data.get("notes"),
            )
            return jsonify(result.to_dict()), 201
        except Exception as e:
            return jsonify({"error": str(e)}), 400

    @app.route("/api/actor", methods=["POST"])
    def add_actor():
        """Add new threat actor."""
        data = request.get_json()
        if not data or "name" not in data:
            return jsonify({"error": "Actor name required"}), 400
        try:
            result = OSINTDatabase.add_actor(
                name=data["name"],
                aliases=",".join(data.get("aliases", []))
                if data.get("aliases")
                else None,
                attribution=data.get("attribution"),
                active_since=data.get("active_since"),
                known_tools=data.get("known_tools"),
                tactics=data.get("tactics"),
                notes=data.get("notes"),
            )
            return jsonify(result.to_dict()), 201
        except Exception as e:
            return jsonify({"error": str(e)}), 400

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({"error": "Endpoint not found"}), 404

    @app.errorhandler(500)
    def server_error(error):
        return jsonify({"error": "Internal server error"}), 500

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=DEBUG, host="0.0.0.0", port=5000)
