import pytest
from src.app import create_app
from src.models import db


@pytest.fixture
def app():
    """Create test app."""
    app = create_app()
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"
    app.config["TESTING"] = True

    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    """Create test client."""
    return app.test_client()


@pytest.fixture
def runner(app):
    """Create test runner."""
    return app.test_cli_runner()


def test_index(client):
    """Test index route."""
    response = client.get("/")
    assert response.status_code == 200
    assert b"OSINT Intelligence Dashboard API" in response.data


def test_add_ip(client):
    """Test adding IP."""
    data = {
        "ip": "192.168.1.1",
        "geolocation": "USA",
        "asn": "AS15169",
        "notes": "Test IP",
        "tags": ["test"],
    }
    response = client.post("/api/ip", json=data)
    assert response.status_code == 201
    assert response.json["ip"] == "192.168.1.1"


def test_get_ips(client):
    """Test retrieving IPs."""
    client.post("/api/ip", json={"ip": "10.0.0.1", "geolocation": "UK"})
    response = client.get("/api/ips")
    assert response.status_code == 200
    assert response.json["count"] == 1


def test_search_ips(client):
    """Test searching IPs."""
    client.post("/api/ip", json={"ip": "192.168.1.5", "geolocation": "Russia"})
    response = client.get("/api/ips?query=Russia")
    assert response.status_code == 200
    assert response.json["count"] == 1


def test_add_domain(client):
    """Test adding domain."""
    data = {
        "domain": "example.com",
        "registrar": "GoDaddy",
        "registered_date": "2023-01-01",
        "tags": ["phishing"],
    }
    response = client.post("/api/domain", json=data)
    assert response.status_code == 201
    assert response.json["domain"] == "example.com"


def test_get_domains(client):
    """Test retrieving domains."""
    client.post("/api/domain", json={"domain": "test.com"})
    response = client.get("/api/domains")
    assert response.status_code == 200
    assert response.json["count"] == 1


def test_add_actor(client):
    """Test adding threat actor."""
    data = {
        "name": "APT28",
        "aliases": ["Fancy Bear", "Sofacy"],
        "attribution": "Russia",
    }
    response = client.post("/api/actor", json=data)
    assert response.status_code == 201
    assert response.json["name"] == "APT28"


def test_get_actors(client):
    """Test retrieving actors."""
    client.post("/api/actor", json={"name": "TestActor"})
    response = client.get("/api/actors")
    assert response.status_code == 200
    assert response.json["count"] == 1


def test_get_nonexistent_ip(client):
    """Test getting nonexistent IP (edge case)."""
    response = client.get("/api/ip/999.999.999.999")
    assert response.status_code == 404
    assert response.json["error"] == "IP not found"


def test_invalid_post_missing_field(client):
    """Test POST with missing required field (edge case)."""
    response = client.post("/api/ip", json={"geolocation": "USA"})
    assert response.status_code == 400
    assert "required" in response.json["error"].lower()
