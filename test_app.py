"""Endpoint tests for app.py.

Focus: the not-ready paths must return JSON *with* a 503 status. Returning a
dict through a plain ``starlette.responses.Response`` raises AttributeError
because Response.render() calls .encode() on the content, so the degraded
path used to surface as a 500 (which the Helm liveness probe reads as a
failure) instead of the documented 503.

app.py and gfwlist/provider.py validate their env vars at import time, so
those are stubbed before the import.
"""

import os
import unittest
from unittest.mock import patch

with patch.dict(
    os.environ,
    {
        "PAC_PROXY": "SOCKS5 127.0.0.1:1080; DIRECT;",
        "REMOTE_PAC_URL": "http://unused.invalid/proxy.pac",
    },
):
    import app as app_module

from fastapi.testclient import TestClient


class HealthTests(unittest.TestCase):
    # TestClient is not used as a context manager on purpose: entering it runs
    # the lifespan, which would seed the cache from the network.
    def setUp(self) -> None:
        self.client = TestClient(app_module.app)

    def test_ok_when_gfwlist_ready(self):
        with (
            patch.object(app_module, "is_gfwlist_ready", return_value=True),
            patch.object(app_module, "is_flora_ready", return_value=True),
            patch.object(app_module, "is_whitelist_ready", return_value=False),
        ):
            response = self.client.get("/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {
                "status": "ok",
                "gfwlist_pac": True,
                "flora_pac": True,
                "whitelist_pac": False,
            },
        )

    def test_degraded_returns_503_with_json_body(self):
        with (
            patch.object(app_module, "is_gfwlist_ready", return_value=False),
            patch.object(app_module, "is_flora_ready", return_value=False),
            patch.object(app_module, "is_whitelist_ready", return_value=False),
        ):
            response = self.client.get("/health")

        # The regression: this used to raise inside the handler and yield 500.
        self.assertEqual(response.status_code, 503)
        self.assertEqual(
            response.json(),
            {
                "status": "degraded",
                "gfwlist_pac": False,
                "flora_pac": False,
                "whitelist_pac": False,
            },
        )


class RulesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(app_module.app)

    def test_remote_not_ready_returns_503_with_json_body(self):
        with patch.object(app_module, "get_gfwlist_rules", return_value=None):
            response = self.client.get("/rules.json?source=remote")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"error": "Remote PAC rules not yet ready"})

    def test_whitelist_not_ready_returns_503_with_json_body(self):
        with patch.object(app_module, "get_whitelist_domains", return_value=None):
            response = self.client.get("/rules.json?source=whitelist")

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json(), {"error": "Whitelist data not yet ready"})

    def test_remote_ready_returns_rules(self):
        rules = [[["example.com"], ["blocked.example"]]]
        with patch.object(
            app_module,
            "get_gfwlist_rules",
            return_value={"rules": rules, "proxy": "SOCKS5 1.2.3.4:1080;"},
        ):
            response = self.client.get("/rules.json?source=remote")

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["source"], "remote")
        self.assertEqual(body["type"], "gfwlist")
        self.assertEqual(body["rules"], rules)


if __name__ == "__main__":
    unittest.main()
