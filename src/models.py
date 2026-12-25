from datetime import datetime, timezone

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def utcnow() -> datetime:
    """Naive UTC time, which is what SQLite stores."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class IPAddress(db.Model):
    __tablename__ = "ip_addresses"

    id = db.Column(db.Integer, primary_key=True)
    ip = db.Column(db.String(45), unique=True, nullable=False, index=True)
    geolocation = db.Column(db.String(255))
    asn = db.Column(db.String(50))
    reverse_dns = db.Column(db.String(255))
    last_seen = db.Column(db.DateTime, default=utcnow)
    tags = db.Column(db.String(500))  # comma-separated
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "ip": self.ip,
            "geolocation": self.geolocation,
            "asn": self.asn,
            "reverse_dns": self.reverse_dns,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "tags": self.tags.split(",") if self.tags else [],
            "notes": self.notes,
        }


class Domain(db.Model):
    __tablename__ = "domains"

    id = db.Column(db.Integer, primary_key=True)
    domain = db.Column(db.String(255), unique=True, nullable=False, index=True)
    registered_date = db.Column(db.String(50))
    registrar = db.Column(db.String(255))
    name_servers = db.Column(db.String(500))  # comma-separated
    tags = db.Column(db.String(500))
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "domain": self.domain,
            "registered_date": self.registered_date,
            "registrar": self.registrar,
            "name_servers": (
                self.name_servers.split(",") if self.name_servers else []
            ),
            "tags": self.tags.split(",") if self.tags else [],
            "notes": self.notes,
        }


class ThreatActor(db.Model):
    __tablename__ = "threat_actors"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(255), unique=True, nullable=False, index=True)
    aliases = db.Column(db.String(500))  # comma-separated
    attribution = db.Column(db.String(255))  # e.g., "Russia", "North Korea"
    active_since = db.Column(db.String(50))
    known_tools = db.Column(db.Text)
    tactics = db.Column(db.Text)
    notes = db.Column(db.Text)
    created_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "aliases": self.aliases.split(",") if self.aliases else [],
            "attribution": self.attribution,
            "active_since": self.active_since,
            "known_tools": self.known_tools,
            "tactics": self.tactics,
            "notes": self.notes,
        }


class IndicatorRelationship(db.Model):
    __tablename__ = "indicator_relationships"

    id = db.Column(db.Integer, primary_key=True)
    source_type = db.Column(db.String(50))  # "ip", "domain", "actor"
    source_id = db.Column(db.String(255))
    target_type = db.Column(db.String(50))
    target_id = db.Column(db.String(255))
    relationship_type = db.Column(db.String(50))  # "hosts", "controls", "uses"
    confidence = db.Column(db.Float, default=0.0)  # 0.0-1.0
    created_at = db.Column(db.DateTime, default=utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "source_type": self.source_type,
            "source_id": self.source_id,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "relationship_type": self.relationship_type,
            "confidence": self.confidence,
        }
