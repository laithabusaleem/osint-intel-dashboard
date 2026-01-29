import pytest
from src.db import OSINTDatabase
from src.app import create_app
from src.models import db


@pytest.fixture
def app():
    """Create test app."""
    app = create_app()
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///:memory:"

    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


def test_add_and_get_ip(app):
    """Test adding and retrieving IP."""
    with app.app_context():
        OSINTDatabase.add_ip("192.168.1.1", geolocation="USA")
        result = OSINTDatabase.get_ip("192.168.1.1")
        assert result is not None
        assert result.ip == "192.168.1.1"
        assert result.geolocation == "USA"


def test_search_ips(app):
    """Test IP search functionality."""
    with app.app_context():
        OSINTDatabase.add_ip("10.0.0.1", geolocation="Russia")
        OSINTDatabase.add_ip("10.0.0.2", geolocation="USA")
        results = OSINTDatabase.search_ips("Russia")
        assert len(results) == 1


def test_add_and_get_domain(app):
    """Test adding and retrieving domain."""
    with app.app_context():
        OSINTDatabase.add_domain("example.com", registrar="GoDaddy")
        result = OSINTDatabase.get_domain("example.com")
        assert result is not None
        assert result.domain == "example.com"


def test_add_and_get_actor(app):
    """Test adding and retrieving threat actor."""
    with app.app_context():
        OSINTDatabase.add_actor("APT28", attribution="Russia")
        result = OSINTDatabase.get_actor("APT28")
        assert result is not None
        assert result.name == "APT28"


def test_delete_ip(app):
    """Test IP deletion (edge case)."""
    with app.app_context():
        OSINTDatabase.add_ip("11.22.33.44", geolocation="Brazil")
        OSINTDatabase.delete_ip("11.22.33.44")
        result = OSINTDatabase.get_ip("11.22.33.44")
        assert result is None
