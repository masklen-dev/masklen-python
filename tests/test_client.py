"""Tests for MasklenClient using mocked urllib.request.urlopen."""

from __future__ import annotations

import io
import json
import unittest
from unittest.mock import MagicMock, patch

from masklen import (
    BatchItemError,
    BatchResult,
    Locale,
    Location,
    LookupResult,
    MasklenClient,
    MasklenError,
    Network,
    Privacy,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mock_response(payload: dict, status: int = 200) -> MagicMock:
    """Return a MagicMock that behaves like an HTTP response context manager."""
    body = json.dumps(payload).encode("utf-8")
    mock_resp = MagicMock()
    mock_resp.read.return_value = body
    mock_resp.status = status
    mock_resp.__enter__ = lambda s: s
    mock_resp.__exit__ = MagicMock(return_value=False)
    return mock_resp


def _mock_http_error(payload: dict, code: int) -> "urllib.error.HTTPError":
    import urllib.error

    body = json.dumps(payload).encode("utf-8")
    fp = io.BytesIO(body)

    class _HTTPError(urllib.error.HTTPError):
        def read(self):
            return body

    return _HTTPError(
        url="https://masklen.dev/v1/lookup",
        code=code,
        msg="Error",
        hdrs=None,  # type: ignore[arg-type]
        fp=fp,
    )


FULL_LOOKUP_PAYLOAD = {
    "ip": "8.8.8.8",
    "location": {
        "city": "Mountain View",
        "region": "California",
        "country": "United States",
        "country_code": "US",
        "latitude": 37.386,
        "longitude": -122.0838,
        "postal_code": "94035",
        "timezone": "America/Los_Angeles",
    },
    "network": {
        "asn": "AS15169",
        "isp": "Google LLC",
        "organization": "Google LLC",
        "domain": "google.com",
    },
    "privacy": {
        "vpn": False,
        "proxy": False,
        "tor": False,
        "hosting": True,
        "threat_level": "low",
    },
    "locale": {
        "currency": "USD",
        "currency_symbol": "$",
        "calling_code": "+1",
        "languages": ["en"],
        "flag": "US",
    },
}


# ---------------------------------------------------------------------------
# Test cases
# ---------------------------------------------------------------------------

class TestLookupSelf(unittest.TestCase):
    """Tests for MasklenClient.lookup_self."""

    @patch("urllib.request.urlopen")
    def test_returns_lookup_result(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_self()

        self.assertIsInstance(result, LookupResult)
        self.assertEqual(result.ip, "8.8.8.8")

    @patch("urllib.request.urlopen")
    def test_location_fields(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_self()

        self.assertIsInstance(result.location, Location)
        assert result.location is not None
        self.assertEqual(result.location.city, "Mountain View")
        self.assertEqual(result.location.country_code, "US")
        self.assertAlmostEqual(result.location.latitude, 37.386)

    @patch("urllib.request.urlopen")
    def test_network_fields(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_self()

        self.assertIsInstance(result.network, Network)
        assert result.network is not None
        self.assertEqual(result.network.asn, "AS15169")
        self.assertEqual(result.network.isp, "Google LLC")

    @patch("urllib.request.urlopen")
    def test_privacy_fields(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_self()

        self.assertIsInstance(result.privacy, Privacy)
        assert result.privacy is not None
        self.assertFalse(result.privacy.vpn)
        self.assertTrue(result.privacy.hosting)
        self.assertEqual(result.privacy.threat_level, "low")

    @patch("urllib.request.urlopen")
    def test_locale_fields(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_self()

        self.assertIsInstance(result.locale, Locale)
        assert result.locale is not None
        self.assertEqual(result.locale.currency, "USD")
        self.assertEqual(result.locale.languages, ["en"])

    @patch("urllib.request.urlopen")
    def test_fields_query_parameter(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        client.lookup_self(fields=["location", "network"])

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        self.assertIn("fields=location%2Cnetwork", req.full_url)

    @patch("urllib.request.urlopen")
    def test_authorization_header(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="my-secret-key")
        client.lookup_self()

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        self.assertEqual(req.get_header("Authorization"), "Bearer my-secret-key")

    @patch("urllib.request.urlopen")
    def test_none_fields_when_missing(self, mock_urlopen: MagicMock) -> None:
        payload = {"ip": "1.2.3.4"}
        mock_urlopen.return_value = _mock_response(payload)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_self()

        self.assertIsNone(result.location)
        self.assertIsNone(result.network)
        self.assertIsNone(result.privacy)
        self.assertIsNone(result.locale)


class TestLookup(unittest.TestCase):
    """Tests for MasklenClient.lookup."""

    @patch("urllib.request.urlopen")
    def test_ip_in_url_path(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        client.lookup("8.8.8.8")

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        self.assertIn("/v1/lookup/8.8.8.8", req.full_url)

    @patch("urllib.request.urlopen")
    def test_returns_lookup_result(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup("8.8.8.8")

        self.assertIsInstance(result, LookupResult)
        self.assertEqual(result.ip, "8.8.8.8")

    @patch("urllib.request.urlopen")
    def test_ipv6_address_encoded(self, mock_urlopen: MagicMock) -> None:
        payload = {"ip": "2001:4860:4860::8888"}
        mock_urlopen.return_value = _mock_response(payload)
        client = MasklenClient(api_key="test-key")
        client.lookup("2001:4860:4860::8888")

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        # Colons should be percent-encoded in the path
        self.assertNotIn("2001:4860", req.full_url)
        self.assertIn("/v1/lookup/", req.full_url)

    @patch("urllib.request.urlopen")
    def test_fields_passed_as_query(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(FULL_LOOKUP_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        client.lookup("8.8.8.8", fields=["privacy"])

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        self.assertIn("fields=privacy", req.full_url)


class TestLookupBatch(unittest.TestCase):
    """Tests for MasklenClient.lookup_batch."""

    BATCH_PAYLOAD = {
        "results": [
            {
                "ip": "8.8.8.8",
                "location": None,
                "network": None,
                "privacy": None,
                "locale": None,
            },
            {
                "ip": "1.1.1.1",
                "location": None,
                "network": None,
                "privacy": None,
                "locale": None,
            },
        ]
    }

    BATCH_WITH_ERROR_PAYLOAD = {
        "results": [
            {
                "ip": "8.8.8.8",
                "location": None,
                "network": None,
                "privacy": None,
                "locale": None,
            },
            {
                "ip": "999.999.999.999",
                "error": {
                    "error_code": "invalid_ip",
                    "error_message": "The provided IP address is not valid.",
                },
            },
        ]
    }

    @patch("urllib.request.urlopen")
    def test_returns_batch_result(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(self.BATCH_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_batch(["8.8.8.8", "1.1.1.1"])

        self.assertIsInstance(result, BatchResult)
        self.assertEqual(len(result.results), 2)

    @patch("urllib.request.urlopen")
    def test_all_successful_items_are_lookup_results(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(self.BATCH_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_batch(["8.8.8.8", "1.1.1.1"])

        for item in result.results:
            self.assertIsInstance(item, LookupResult)

    @patch("urllib.request.urlopen")
    def test_error_items_are_batch_item_errors(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(self.BATCH_WITH_ERROR_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_batch(["8.8.8.8", "999.999.999.999"])

        self.assertEqual(len(result.results), 2)
        self.assertIsInstance(result.results[0], LookupResult)
        self.assertIsInstance(result.results[1], BatchItemError)

    @patch("urllib.request.urlopen")
    def test_batch_item_error_fields(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(self.BATCH_WITH_ERROR_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        result = client.lookup_batch(["8.8.8.8", "999.999.999.999"])

        error_item = result.results[1]
        self.assertIsInstance(error_item, BatchItemError)
        assert isinstance(error_item, BatchItemError)
        self.assertEqual(error_item.ip, "999.999.999.999")
        self.assertEqual(error_item.error_code, "invalid_ip")

    @patch("urllib.request.urlopen")
    def test_post_method_used(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(self.BATCH_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        client.lookup_batch(["8.8.8.8"])

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        self.assertEqual(req.method, "POST")

    @patch("urllib.request.urlopen")
    def test_request_body_contains_ips(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(self.BATCH_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        client.lookup_batch(["8.8.8.8", "1.1.1.1"])

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        body = json.loads(req.data)
        self.assertEqual(body["ips"], ["8.8.8.8", "1.1.1.1"])

    @patch("urllib.request.urlopen")
    def test_fields_passed_as_query(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response(self.BATCH_PAYLOAD)
        client = MasklenClient(api_key="test-key")
        client.lookup_batch(["8.8.8.8"], fields=["location", "privacy"])

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        self.assertIn("fields=", req.full_url)


class TestErrorHandling(unittest.TestCase):
    """Tests for MasklenError exception propagation."""

    @patch("urllib.request.urlopen")
    def test_http_error_raises_masklen_error(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.side_effect = _mock_http_error(
            {"error_code": "unauthorized", "error_message": "Invalid API key."},
            code=401,
        )
        client = MasklenClient(api_key="bad-key")

        with self.assertRaises(MasklenError) as ctx:
            client.lookup_self()

        exc = ctx.exception
        self.assertEqual(exc.status_code, 401)
        self.assertEqual(exc.error_code, "unauthorized")
        self.assertEqual(exc.error_message, "Invalid API key.")

    @patch("urllib.request.urlopen")
    def test_masklen_error_is_exception(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.side_effect = _mock_http_error(
            {"error_code": "rate_limited", "error_message": "Too many requests."},
            code=429,
        )
        client = MasklenClient(api_key="test-key")

        with self.assertRaises(Exception):
            client.lookup_self()

    @patch("urllib.request.urlopen")
    def test_500_error_handled(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.side_effect = _mock_http_error(
            {"error_code": "internal_error", "error_message": "Something went wrong."},
            code=500,
        )
        client = MasklenClient(api_key="test-key")

        with self.assertRaises(MasklenError) as ctx:
            client.lookup("1.2.3.4")

        self.assertEqual(ctx.exception.status_code, 500)

    @patch("urllib.request.urlopen")
    def test_non_json_error_body_handled(self, mock_urlopen: MagicMock) -> None:
        import urllib.error

        fp = io.BytesIO(b"Internal Server Error")

        class _PlainHTTPError(urllib.error.HTTPError):
            def read(self):
                return b"Internal Server Error"

        mock_urlopen.side_effect = _PlainHTTPError(
            url="https://masklen.dev/v1/lookup",
            code=503,
            msg="Service Unavailable",
            hdrs=None,  # type: ignore[arg-type]
            fp=fp,
        )
        client = MasklenClient(api_key="test-key")

        with self.assertRaises(MasklenError) as ctx:
            client.lookup_self()

        exc = ctx.exception
        self.assertEqual(exc.status_code, 503)
        self.assertEqual(exc.error_code, "unknown_error")

    def test_masklen_error_str(self) -> None:
        err = MasklenError(403, "forbidden", "Access denied.")
        self.assertIn("403", str(err))
        self.assertIn("forbidden", str(err))
        self.assertIn("Access denied.", str(err))


class TestCustomBaseUrl(unittest.TestCase):
    """Tests for custom base_url configuration."""

    @patch("urllib.request.urlopen")
    def test_custom_base_url_used(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response({"ip": "127.0.0.1"})
        client = MasklenClient(api_key="test-key", base_url="http://localhost:8080")
        client.lookup_self()

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        self.assertTrue(req.full_url.startswith("http://localhost:8080"))

    @patch("urllib.request.urlopen")
    def test_trailing_slash_stripped_from_base_url(self, mock_urlopen: MagicMock) -> None:
        mock_urlopen.return_value = _mock_response({"ip": "127.0.0.1"})
        client = MasklenClient(api_key="test-key", base_url="http://localhost:8080/")
        client.lookup_self()

        call_args = mock_urlopen.call_args
        req = call_args[0][0]
        # Should not have double slash
        self.assertNotIn("//v1", req.full_url)


if __name__ == "__main__":
    unittest.main()
