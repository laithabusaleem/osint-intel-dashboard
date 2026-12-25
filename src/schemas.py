import ipaddress
import re
from typing import Annotated, List, Optional

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    StringConstraints,
    field_validator,
)

DOMAIN_LABEL = re.compile(r"(?!-)[A-Za-z0-9_-]{1,63}(?<!-)")


def _no_comma(value: str) -> str:
    # Lists are stored as comma-separated text.
    if "," in value:
        raise ValueError("must not contain a comma")
    return value


def _text(max_length: int):
    return Annotated[str, StringConstraints(max_length=max_length)]


ListItem = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=255),
    AfterValidator(_no_comma),
]


class IndicatorSchema(BaseModel):
    """Shared behaviour: unknown fields are an error, not silently dropped."""

    model_config = ConfigDict(extra="forbid")

    def to_columns(self) -> dict:
        """Only the fields the client sent, with lists joined for storage."""
        return {
            key: ",".join(value) if isinstance(value, list) else value
            for key, value in self.model_dump(exclude_unset=True).items()
        }


class IPAddressSchema(IndicatorSchema):
    ip: str
    geolocation: Optional[_text(255)] = None
    asn: Optional[_text(50)] = None
    reverse_dns: Optional[_text(255)] = None
    tags: Optional[List[ListItem]] = None
    notes: Optional[_text(10_000)] = None

    @field_validator("ip")
    @classmethod
    def valid_ip(cls, value: str) -> str:
        return str(ipaddress.ip_address(value.strip()))


class DomainSchema(IndicatorSchema):
    domain: str
    registered_date: Optional[_text(50)] = None
    registrar: Optional[_text(255)] = None
    name_servers: Optional[List[ListItem]] = None
    tags: Optional[List[ListItem]] = None
    notes: Optional[_text(10_000)] = None

    @field_validator("domain")
    @classmethod
    def valid_domain(cls, value: str) -> str:
        try:
            name = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("not a valid domain name") from None
        labels = name.split(".")
        if (
            len(name) > 253
            or len(labels) < 2
            or not all(DOMAIN_LABEL.fullmatch(label) for label in labels)
        ):
            raise ValueError("not a valid domain name")
        return name


class ThreatActorSchema(IndicatorSchema):
    name: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=1, max_length=255)
    ]
    aliases: Optional[List[ListItem]] = None
    attribution: Optional[_text(255)] = None
    active_since: Optional[_text(50)] = None
    known_tools: Optional[_text(10_000)] = None
    tactics: Optional[_text(10_000)] = None
    notes: Optional[_text(10_000)] = None
