import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.app import MAX_LIMIT, check_exposure, create_app
from tests.conftest import TEST_CONFIG

ROOT = Path(__file__).parent.parent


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
    assert response.json["details"] == [{"field": "ip", "message": "Field required"}]


def test_update_keeps_fields_that_were_not_sent(client):
    client.post("/api/ip", json={"ip": "10.0.0.1", "geolocation": "UK", "tags": ["c2"]})
    response = client.post("/api/ip", json={"ip": "10.0.0.1", "notes": "seen again"})
    assert response.json["geolocation"] == "UK"
    assert response.json["tags"] == ["c2"]
    assert response.json["notes"] == "seen again"


@pytest.mark.parametrize(
    "path, body",
    [
        ("/api/ip", {"ip": "999.999.999.999"}),
        ("/api/ip", {"ip": {"nested": 1}}),
        ("/api/ip", {"ip": "10.0.0.1", "tags": "c2"}),
        ("/api/ip", {"ip": "10.0.0.1", "tags": ["a,b"]}),
        ("/api/ip", {"ip": "10.0.0.1", "id": 7}),
        ("/api/ip", 5),
        ("/api/ip", ["ip"]),
        ("/api/domain", {"domain": "<script>alert(1)</script>"}),
        ("/api/domain", {"domain": "no-dot"}),
        ("/api/actor", {"name": "  "}),
    ],
)
def test_invalid_bodies_are_rejected_without_internals(client, path, body):
    response = client.post(path, json=body)
    assert response.status_code == 400
    assert "sql" not in response.text.lower()
    assert client.get(path + "s").json["count"] == 0


def test_malformed_json_is_a_json_400(client):
    response = client.post("/api/ip", data="{", content_type="application/json")
    assert response.status_code == 400
    assert "error" in response.json


def test_domains_are_normalised(client):
    client.post("/api/domain", json={"domain": "Example.COM."})
    assert client.get("/api/domain/EXAMPLE.com").json["domain"] == "example.com"


def test_limit_is_clamped(client, monkeypatch):
    monkeypatch.setattr("src.app.MAX_LIMIT", 2)
    for i in range(4):
        client.post("/api/ip", json={"ip": f"10.0.0.{i}"})
    for limit in ("-1", "99999999999999999999"):
        response = client.get(f"/api/ips?limit={limit}")
        assert response.status_code == 200
        assert response.json["count"] <= 2
    assert MAX_LIMIT > 2


def test_search_wildcards_are_literal(client):
    client.post("/api/ip", json={"ip": "10.0.0.1", "notes": "plain"})
    client.post("/api/ip", json={"ip": "10.0.0.2", "notes": "100% sure"})
    response = client.get("/api/ips", query_string={"query": "%"})
    assert [r["ip"] for r in response.json["results"]] == ["10.0.0.2"]


def test_writes_need_the_token_when_configured():
    client = create_app({**TEST_CONFIG, "API_TOKEN": "test-token"}).test_client()
    body = {"ip": "10.0.0.1"}
    wrong = {"Authorization": "Bearer nope"}
    right = {"Authorization": "Bearer test-token"}
    assert client.post("/api/ip", json=body).status_code == 401
    assert client.post("/api/ip", json=body, headers=wrong).status_code == 401
    assert client.post("/api/ip", json=body, headers=right).status_code == 201
    assert client.get("/api/ips").status_code == 200


def test_refuses_unsafe_network_exposure():
    check_exposure("127.0.0.1", debug=True, token="")
    check_exposure("0.0.0.0", debug=False, token="t")
    with pytest.raises(SystemExit, match="DEBUG"):
        check_exposure("0.0.0.0", debug=True, token="t")
    with pytest.raises(SystemExit, match="API_TOKEN"):
        check_exposure("0.0.0.0", debug=False, token="")


def test_defaults_are_local_and_not_debug():
    code = "import src.config as c; print(c.HOST, c.DEBUG)"
    env = {"HOST": "", "DEBUG": ""}
    out = subprocess.run(
        [sys.executable, "-c", code],
        cwd=ROOT,
        env={**os.environ, **env},
        capture_output=True,
        text=True,
        check=True,
    )
    assert out.stdout.split() == ["127.0.0.1", "False"]
