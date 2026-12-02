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


if __name__ == "__main__":
    unittest.main()
