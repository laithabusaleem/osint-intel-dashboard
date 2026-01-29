from pydantic import BaseModel, Field
from typing import Optional, List
from datetime import datetime


class IPAddressSchema(BaseModel):
    ip: str
    geolocation: Optional[str] = None
    asn: Optional[str] = None
    reverse_dns: Optional[str] = None
    tags: Optional[List[str]] = None
    notes: Optional[str] = None

    class Config:
        from_attributes = True


class DomainSchema(BaseModel):
    domain: str
    registered_date: Optional[str] = None
    registrar: Optional[str] = None
    name_servers: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    notes: Optional[str] = None

    class Config:
        from_attributes = True


class ThreatActorSchema(BaseModel):
    name: str
    aliases: Optional[List[str]] = None
    attribution: Optional[str] = None
    active_since: Optional[str] = None
    known_tools: Optional[str] = None
    tactics: Optional[str] = None
    notes: Optional[str] = None

    class Config:
        from_attributes = True


class IndicatorRelationshipSchema(BaseModel):
    source_type: str
    source_id: str
    target_type: str
    target_id: str
    relationship_type: str
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)

    class Config:
        from_attributes = True
