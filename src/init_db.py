from src.app import create_app
from src.models import db
from src.db import OSINTDatabase


def initialize_database():
    """Initialize database with sample OSINT data."""
    app = create_app()

    with app.app_context():
        db.create_all()

        # Sample IPs
        sample_ips = [
            {
                "ip": "192.168.1.100",
                "geolocation": "Russia",
                "asn": "AS13335",
                "reverse_dns": "c2.example.com",
                "notes": "Known C2 server",
                "tags": ["c2", "malware"],
            },
            {
                "ip": "203.0.113.45",
                "geolocation": "China",
                "asn": "AS58453",
                "reverse_dns": "phishing.example.com",
                "notes": "Phishing infrastructure",
                "tags": ["phishing", "spear-phishing"],
            },
        ]

        for ip_data in sample_ips:
            tags = ip_data.pop("tags", [])
            OSINTDatabase.add_ip(
                **ip_data, tags=",".join(tags) if tags else None
            )

        # Sample Domains
        sample_domains = [
            {
                "domain": "cobalt-c2.example.com",
                "registered_date": "2023-01-15",
                "registrar": "GoDaddy",
                "name_servers": "ns1.example.com,ns2.example.com",
                "notes": "Cobalt Strike C2 server",
                "tags": ["cobalt-strike", "c2"],
            },
            {
                "domain": "wizard-phish.example.com",
                "registered_date": "2023-02-20",
                "registrar": "Namecheap",
                "notes": "Phishing domain used by Wizard Spider",
                "tags": ["phishing", "wizard-spider"],
            },
        ]

        for domain_data in sample_domains:
            tags = domain_data.pop("tags", [])
            ns = domain_data.pop("name_servers", None)
            OSINTDatabase.add_domain(
                **domain_data,
                name_servers=ns,
                tags=",".join(tags) if tags else None
            )

        # Sample Threat Actors
        sample_actors = [
            {
                "name": "Wizard Spider",
                "aliases": "TEMP.MixMaster,Gorgon Group",
                "attribution": "Russia",
                "active_since": "2015",
                "known_tools": "Cobalt Strike, Emotet, TrickBot",
                "tactics": "Initial Access, Lateral Movement, Data Exfiltration",
                "notes": "Financial threat actor",
            },
            {
                "name": "APT28",
                "aliases": "Fancy Bear, Sofacy",
                "attribution": "Russia",
                "active_since": "2008",
                "known_tools": "X-Agent, X-Tunnel, Outlook backdoor",
                "tactics": "Spear-phishing, Exploitation, Persistence",
                "notes": "Attributed to GRU",
            },
        ]

        for actor_data in sample_actors:
            OSINTDatabase.add_actor(**actor_data)

        print("Database initialized with sample OSINT data.")


if __name__ == "__main__":
    initialize_database()
