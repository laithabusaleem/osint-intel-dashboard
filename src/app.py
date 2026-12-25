import hmac
import ipaddress

from flask import Flask, jsonify, request
from pydantic import ValidationError
from werkzeug.exceptions import HTTPException

from src.config import API_TOKEN, DATABASE_URL, DEBUG, HOST, PORT
from src.db import OSINTDatabase
from src.models import db
from src.schemas import DomainSchema, IPAddressSchema, ThreatActorSchema

DEFAULT_LIMIT = 50
MAX_LIMIT = 500


def create_app(config: dict = None):
    """Create Flask application. `config` overrides the defaults, e.g. in tests."""
    app = Flask(__name__)
    app.config["SQLALCHEMY_DATABASE_URI"] = DATABASE_URL
    app.config["API_TOKEN"] = API_TOKEN
    app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
    # The database engine is created by init_app, so overrides must come first.
    app.config.update(config or {})
    app.json.sort_keys = False

    db.init_app(app)

    with app.app_context():
        db.create_all()

    @app.before_request
    def require_token_for_writes():
        token = app.config["API_TOKEN"]
        if not token or request.method in ("GET", "HEAD", "OPTIONS"):
            return None
        sent = request.headers.get("Authorization", "")
        if hmac.compare_digest(sent.encode(), f"Bearer {token}".encode()):
            return None
        return jsonify({"error": "Missing or invalid API token"}), 401

    def search(search_function):
        limit = request.args.get("limit", DEFAULT_LIMIT, type=int)
        limit = max(1, min(limit, MAX_LIMIT))
        results = search_function(request.args.get("query"), limit)
        return jsonify({"results": [r.to_dict() for r in results], "count": len(results)})

    def save(schema, key, add_function):
        columns = schema.model_validate(request.get_json()).to_columns()
        result = add_function(columns.pop(key), **columns)
        return jsonify(result.to_dict()), 201

    # API Routes
    @app.route("/", methods=["GET"])
    def index():
        return jsonify({"message": "OSINT Intelligence Dashboard API", "version": "1.0"})

    @app.route("/api/ips", methods=["GET"])
    def get_ips():
        """List or search IPs."""
        return search(OSINTDatabase.search_ips)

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
        return search(OSINTDatabase.search_domains)

    @app.route("/api/domain/<domain>", methods=["GET"])
    def get_domain(domain):
        """Get specific domain details."""
        result = OSINTDatabase.get_domain(domain.lower())
        if not result:
            return jsonify({"error": "Domain not found"}), 404
        return jsonify(result.to_dict())

    @app.route("/api/actors", methods=["GET"])
    def get_actors():
        """List or search threat actors."""
        return search(OSINTDatabase.search_actors)

    @app.route("/api/actor/<actor>", methods=["GET"])
    def get_actor(actor):
        """Get specific threat actor details."""
        result = OSINTDatabase.get_actor(actor)
        if not result:
            return jsonify({"error": "Actor not found"}), 404
        return jsonify(result.to_dict())

    @app.route("/api/ip", methods=["POST"])
    def add_ip():
        """Add an IP, or update the given fields of an existing one."""
        return save(IPAddressSchema, "ip", OSINTDatabase.add_ip)

    @app.route("/api/domain", methods=["POST"])
    def add_domain():
        """Add a domain, or update the given fields of an existing one."""
        return save(DomainSchema, "domain", OSINTDatabase.add_domain)

    @app.route("/api/actor", methods=["POST"])
    def add_actor():
        """Add a threat actor, or update the given fields of an existing one."""
        return save(ThreatActorSchema, "name", OSINTDatabase.add_actor)

    @app.errorhandler(ValidationError)
    def invalid_body(error):
        details = [
            {"field": ".".join(map(str, e["loc"])), "message": e["msg"]}
            for e in error.errors()
        ]
        return jsonify({"error": "Invalid request body", "details": details}), 400

    @app.errorhandler(HTTPException)
    def http_error(error):
        return jsonify({"error": error.description}), error.code

    return app


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_exposure(host: str, debug: bool, token: str):
    """Refuse to expose the debugger or unauthenticated writes to the network."""
    if is_loopback(host):
        return
    if debug:
        raise SystemExit("Refusing to start: DEBUG=true with a non-localhost HOST.")
    if not token:
        raise SystemExit("Refusing to start: set API_TOKEN to use a non-localhost HOST.")


if __name__ == "__main__":
    check_exposure(HOST, DEBUG, API_TOKEN)
    create_app().run(debug=DEBUG, host=HOST, port=PORT)
