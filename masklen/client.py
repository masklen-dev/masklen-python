from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Optional

from .exceptions import MasklenError
from .types import BatchResult, LookupResult


class MasklenClient:
    """Client for the masklen.dev IP intelligence API.

    Parameters
    ----------
    api_key:
        Your masklen.dev API key.
    base_url:
        Override the default base URL (useful for testing).
    """

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://masklen.dev",
    ) -> None:
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _request(
        self,
        method: str,
        path: str,
        query: Optional[dict[str, str]] = None,
        body: Optional[dict[str, Any]] = None,
    ) -> Any:
        """Send an HTTP request and return the parsed JSON response.

        Parameters
        ----------
        method:
            HTTP method ("GET" or "POST").
        path:
            URL path, e.g. "/v1/lookup".
        query:
            Optional mapping of query string parameters.
        body:
            Optional request body (serialized to JSON for POST requests).

        Raises
        ------
        MasklenError
            If the server returns a non-2xx HTTP status code.
        """
        url = self._base_url + path
        if query:
            url = url + "?" + urllib.parse.urlencode(query)

        headers: dict[str, str] = {
            "Authorization": f"Bearer {self._api_key}",
            "Accept": "application/json",
        }

        data: Optional[bytes] = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)

        try:
            with urllib.request.urlopen(req) as resp:
                raw = resp.read()
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            try:
                payload = json.loads(raw)
            except (json.JSONDecodeError, ValueError):
                payload = {}

            raise MasklenError(
                status_code=exc.code,
                error_code=payload.get("error_code", "unknown_error"),
                error_message=payload.get("error_message", exc.reason or "Unknown error"),
            ) from exc

    @staticmethod
    def _fields_query(fields: Optional[list[str]]) -> dict[str, str]:
        """Convert an optional fields list to a query parameter dict."""
        if not fields:
            return {}
        return {"fields": ",".join(fields)}

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def lookup_self(self, fields: Optional[list[str]] = None) -> LookupResult:
        """Look up the IP address of the calling client.

        Parameters
        ----------
        fields:
            Optional list of field groups to include in the response.
            Allowed values: "location", "network", "privacy", "locale".

        Returns
        -------
        LookupResult
            Parsed result for the caller's IP address.
        """
        data = self._request("GET", "/v1/lookup", query=self._fields_query(fields))
        return LookupResult.from_dict(data)

    def lookup(self, ip: str, fields: Optional[list[str]] = None) -> LookupResult:
        """Look up a specific IPv4 or IPv6 address.

        Parameters
        ----------
        ip:
            The IP address to look up.
        fields:
            Optional list of field groups to include in the response.
            Allowed values: "location", "network", "privacy", "locale".

        Returns
        -------
        LookupResult
            Parsed result for the given IP address.
        """
        path = f"/v1/lookup/{urllib.parse.quote(ip, safe='')}"
        data = self._request("GET", path, query=self._fields_query(fields))
        return LookupResult.from_dict(data)

    def lookup_batch(
        self,
        ips: list[str],
        fields: Optional[list[str]] = None,
    ) -> BatchResult:
        """Look up multiple IP addresses in a single request (up to 1000).

        Parameters
        ----------
        ips:
            List of IPv4 or IPv6 addresses to look up (max 1000).
        fields:
            Optional list of field groups to include in the response.
            Allowed values: "location", "network", "privacy", "locale".

        Returns
        -------
        BatchResult
            Container whose ``results`` list holds either a
            ``LookupResult`` or a ``BatchItemError`` for each requested IP.
        """
        data = self._request(
            "POST",
            "/v1/lookup/batch",
            query=self._fields_query(fields),
            body={"ips": ips},
        )
        return BatchResult.from_dict(data)
