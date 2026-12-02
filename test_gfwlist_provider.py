"""Seed/retry behaviour of the gfwlist provider.

A failed initial seed used to leave the cache empty for the lifetime of the
process: ``get_pac_content`` returned early on ``_cached_pac is None`` and only
checked staleness afterwards, so nothing ever re-attempted the fetch.
"""

import os
import time
import unittest
from unittest.mock import patch

with patch.dict(os.environ, {"REMOTE_PAC_URL": "http://unused.invalid/proxy.pac"}):
    import gfwlist.provider as provider


class UnseededRetryTests(unittest.TestCase):
    def test_get_pac_content_schedules_retry_when_unseeded(self):
        with (
            patch.object(provider, "_cached_pac", None),
            patch.object(provider, "_trigger_refresh") as trigger,
        ):
            self.assertIsNone(provider.get_pac_content("SOCKS5 127.0.0.1:1080;"))

        trigger.assert_called_once_with()

    def test_get_rules_schedules_retry_when_unseeded(self):
        with (
            patch.object(provider, "_cached_pac", None),
            patch.object(provider, "_trigger_refresh") as trigger,
        ):
            self.assertIsNone(provider.get_rules())

        trigger.assert_called_once_with()

    def test_get_pac_content_does_not_retry_when_fresh(self):
        with (
            patch.object(provider, "_cached_pac", "var proxy = 'stale';"),
            patch.object(provider, "_cached_at", float("inf")),
            patch.object(provider, "_trigger_refresh") as trigger,
        ):
            self.assertIsNotNone(provider.get_pac_content("SOCKS5 1.2.3.4:1080;"))

        trigger.assert_not_called()


class RefreshThrottleTests(unittest.TestCase):
    """Retries must not become a fetch storm while the cache is empty."""

    def test_skips_when_an_attempt_was_made_recently(self):
        with (
            patch.object(provider, "_last_refresh_attempt", time.monotonic()),
            patch.object(provider.asyncio, "create_task") as create_task,
        ):
            provider._trigger_refresh()

        create_task.assert_not_called()

    def test_schedules_once_the_interval_has_passed(self):
        with (
            patch.object(provider, "_last_refresh_attempt", 0.0),
            patch.object(provider.asyncio, "create_task") as create_task,
        ):
            provider._trigger_refresh()

        create_task.assert_called_once()


class _FakeResponse:
    def __init__(self, text: str, status_code: int = 200) -> None:
        self.text = text
        self.status_code = status_code

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _FakeClient:
    def __init__(self, response: _FakeResponse) -> None:
        self._response = response

    async def __aenter__(self) -> "_FakeClient":
        return self

    async def __aexit__(self, *_exc) -> bool:
        return False

    async def get(self, _url: str) -> _FakeResponse:
        return self._response


class _FakeRedis:
    def __init__(self, value: bytes | None) -> None:
        self._value = value

    async def get(self, _key: str) -> bytes | None:
        return self._value


PAC_BODY = "function FindProxyForURL(url, host) { return 'DIRECT'; }"


class FetchValidationTests(unittest.IsolatedAsyncioTestCase):
    """An upstream error page must not be cached as a PAC."""

    async def test_rejects_non_pac_body(self):
        client = _FakeClient(_FakeResponse("<html><body>login required</body></html>"))
        with patch.object(provider, "_build_client", return_value=client):
            self.assertIsNone(await provider._fetch_remote())

    async def test_rejects_empty_body(self):
        client = _FakeClient(_FakeResponse(""))
        with patch.object(provider, "_build_client", return_value=client):
            self.assertIsNone(await provider._fetch_remote())

    async def test_accepts_pac_body(self):
        client = _FakeClient(_FakeResponse(PAC_BODY))
        with patch.object(provider, "_build_client", return_value=client):
            self.assertEqual(await provider._fetch_remote(), PAC_BODY)

    async def test_redis_value_is_validated(self):
        with patch.object(provider, "_redis", _FakeRedis(b"<html>nope</html>")):
            self.assertIsNone(await provider._read_redis())

    async def test_redis_pac_value_is_accepted(self):
        with patch.object(provider, "_redis", _FakeRedis(PAC_BODY.encode())):
            self.assertEqual(await provider._read_redis(), PAC_BODY)


if __name__ == "__main__":
    unittest.main()
