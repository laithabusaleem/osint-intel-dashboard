from typing import List, Optional

from src.models import Domain, IPAddress, ThreatActor, db


class OSINTDatabase:
    """OSINT database operations."""

    @staticmethod
    def add_ip(ip: str, **kwargs):
        """Add or update IP address."""
        existing = IPAddress.query.filter_by(ip=ip).first()
        if existing:
            for key, value in kwargs.items():
                if hasattr(existing, key):
                    setattr(existing, key, value)
            db.session.commit()
            return existing
        new_ip = IPAddress(ip=ip, **kwargs)
        db.session.add(new_ip)
        db.session.commit()
        return new_ip

    @staticmethod
    def add_domain(domain: str, **kwargs):
        """Add or update domain."""
        existing = Domain.query.filter_by(domain=domain).first()
        if existing:
            for key, value in kwargs.items():
                if hasattr(existing, key):
                    setattr(existing, key, value)
            db.session.commit()
            return existing
        new_domain = Domain(domain=domain, **kwargs)
        db.session.add(new_domain)
        db.session.commit()
        return new_domain

    @staticmethod
    def add_actor(name: str, **kwargs):
        """Add or update threat actor."""
        existing = ThreatActor.query.filter_by(name=name).first()
        if existing:
            for key, value in kwargs.items():
                if hasattr(existing, key):
                    setattr(existing, key, value)
            db.session.commit()
            return existing
        new_actor = ThreatActor(name=name, **kwargs)
        db.session.add(new_actor)
        db.session.commit()
        return new_actor

    @staticmethod
    def search_ips(query: str = None, limit: int = 50) -> List[IPAddress]:
        """Search IPs by address or metadata."""
        q = IPAddress.query
        if query:
            q = q.filter(
                (IPAddress.ip.icontains(query, autoescape=True))
                | (IPAddress.geolocation.icontains(query, autoescape=True))
                | (IPAddress.notes.icontains(query, autoescape=True))
            )
        return q.limit(limit).all()

    @staticmethod
    def search_domains(query: str = None, limit: int = 50) -> List[Domain]:
        """Search domains by name or metadata."""
        q = Domain.query
        if query:
            q = q.filter(
                (Domain.domain.icontains(query, autoescape=True))
                | (Domain.registrar.icontains(query, autoescape=True))
                | (Domain.notes.icontains(query, autoescape=True))
            )
        return q.limit(limit).all()

    @staticmethod
    def search_actors(query: str = None, limit: int = 50) -> List[ThreatActor]:
        """Search threat actors by name or aliases."""
        q = ThreatActor.query
        if query:
            q = q.filter(
                (ThreatActor.name.icontains(query, autoescape=True))
                | (ThreatActor.aliases.icontains(query, autoescape=True))
                | (ThreatActor.notes.icontains(query, autoescape=True))
            )
        return q.limit(limit).all()

    @staticmethod
    def get_ip(ip: str) -> Optional[IPAddress]:
        """Get IP by address."""
        return IPAddress.query.filter_by(ip=ip).first()

    @staticmethod
    def get_domain(domain: str) -> Optional[Domain]:
        """Get domain by name."""
        return Domain.query.filter_by(domain=domain).first()

    @staticmethod
    def get_actor(name: str) -> Optional[ThreatActor]:
        """Get threat actor by name."""
        return ThreatActor.query.filter_by(name=name).first()

    @staticmethod
    def delete_ip(ip: str):
        """Delete IP."""
        IPAddress.query.filter_by(ip=ip).delete()
        db.session.commit()

    @staticmethod
    def delete_domain(domain: str):
        """Delete domain."""
        Domain.query.filter_by(domain=domain).delete()
        db.session.commit()

    @staticmethod
    def delete_actor(name: str):
        """Delete threat actor."""
        ThreatActor.query.filter_by(name=name).delete()
        db.session.commit()
