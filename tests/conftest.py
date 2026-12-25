import pytest

from src.app import create_app
from src.models import db

TEST_CONFIG = {
    "SQLALCHEMY_DATABASE_URI": "sqlite:///:memory:",
    "TESTING": True,
    "API_TOKEN": "",
}


@pytest.fixture
def app():
    """App on an in-memory database, never the configured one."""
    app = create_app(TEST_CONFIG)
    with app.app_context():
        assert db.engine.url.database == ":memory:"
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()
