"""masklen -- Official Python SDK for the masklen.dev IP intelligence API."""

from __future__ import annotations

from .client import MasklenClient
from .exceptions import MasklenError
from .types import (
    BatchItemError,
    BatchResult,
    Locale,
    Location,
    LookupResult,
    Network,
    Privacy,
)

__all__ = [
    "MasklenClient",
    "MasklenError",
    "LookupResult",
    "Location",
    "Network",
    "Privacy",
    "Locale",
    "BatchResult",
    "BatchItemError",
]
