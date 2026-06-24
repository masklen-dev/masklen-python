from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional, Union


@dataclass
class Location:
    """Geographic location data for an IP address."""

    city: Optional[str]
    region: Optional[str]
    country: Optional[str]
    country_code: Optional[str]
    latitude: Optional[float]
    longitude: Optional[float]
    postal_code: Optional[str]
    timezone: Optional[str]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Location:
        return cls(
            city=data.get("city"),
            region=data.get("region"),
            country=data.get("country"),
            country_code=data.get("country_code"),
            latitude=data.get("latitude"),
            longitude=data.get("longitude"),
            postal_code=data.get("postal_code"),
            timezone=data.get("timezone"),
        )


@dataclass
class Network:
    """Network / ASN data for an IP address."""

    asn: Optional[str]
    isp: Optional[str]
    organization: Optional[str]
    domain: Optional[str]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Network:
        return cls(
            asn=data.get("asn"),
            isp=data.get("isp"),
            organization=data.get("organization"),
            domain=data.get("domain"),
        )


@dataclass
class Privacy:
    """Privacy and threat data for an IP address."""

    vpn: bool
    proxy: bool
    tor: bool
    hosting: bool
    threat_level: str  # "low" or "medium"

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Privacy:
        return cls(
            vpn=bool(data.get("vpn", False)),
            proxy=bool(data.get("proxy", False)),
            tor=bool(data.get("tor", False)),
            hosting=bool(data.get("hosting", False)),
            threat_level=str(data.get("threat_level", "low")),
        )


@dataclass
class Locale:
    """Locale and regional data for an IP address."""

    currency: Optional[str]
    currency_symbol: Optional[str]
    calling_code: Optional[str]
    languages: list[str]
    flag: Optional[str]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Locale:
        return cls(
            currency=data.get("currency"),
            currency_symbol=data.get("currency_symbol"),
            calling_code=data.get("calling_code"),
            languages=list(data.get("languages", [])),
            flag=data.get("flag"),
        )


@dataclass
class LookupResult:
    """Full lookup result for a single IP address."""

    ip: str
    location: Optional[Location]
    network: Optional[Network]
    privacy: Optional[Privacy]
    locale: Optional[Locale]

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LookupResult:
        location_data = data.get("location")
        network_data = data.get("network")
        privacy_data = data.get("privacy")
        locale_data = data.get("locale")

        return cls(
            ip=str(data["ip"]),
            location=Location.from_dict(location_data) if location_data is not None else None,
            network=Network.from_dict(network_data) if network_data is not None else None,
            privacy=Privacy.from_dict(privacy_data) if privacy_data is not None else None,
            locale=Locale.from_dict(locale_data) if locale_data is not None else None,
        )


@dataclass
class BatchItemError:
    """Error entry returned within a batch lookup when a single IP fails."""

    ip: str
    error_code: str
    error_message: str

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BatchItemError:
        error = data.get("error", {})
        return cls(
            ip=str(data["ip"]),
            error_code=str(error.get("error_code", "")),
            error_message=str(error.get("error_message", "")),
        )


@dataclass
class BatchResult:
    """Container for batch lookup results."""

    results: list[Union[LookupResult, BatchItemError]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BatchResult:
        raw_results: list[Any] = data.get("results", [])
        parsed: list[Union[LookupResult, BatchItemError]] = []
        for item in raw_results:
            if "error" in item:
                parsed.append(BatchItemError.from_dict(item))
            else:
                parsed.append(LookupResult.from_dict(item))
        return cls(results=parsed)
