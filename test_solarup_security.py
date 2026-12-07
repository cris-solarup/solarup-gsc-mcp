import os
import time
import unittest
import asyncio
from types import SimpleNamespace
from unittest.mock import patch
os.environ["AUTH0_ISSUER"] = "https://example.invalid/"
os.environ["AUTH0_CLIENT_ID"] = "test-client"
os.environ["GSC_SKIP_OAUTH"] = "true"

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.testclient import TestClient
import gsc_server as s

class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def token(self, **changes):
        claims = dict(iss=s.ISSUER, aud=s.RESOURCE, sub="auth0|test",
                      azp=s.CLIENT_ID, iat=int(time.time())-5,
                      exp=int(time.time())+300, scope=s.SCOPE,
                      permissions=[s.SCOPE])
        claims.update(changes)
        return jwt.encode(claims, self.key, algorithm="RS256")

    def verify(self, token):
        verifier = s.Auth0Verifier()
        with patch.object(verifier.jwks, "get_signing_key_from_jwt",
                          return_value=SimpleNamespace(key=self.key.public_key())):
            return asyncio.run(verifier.verify_token(token))

    def test_valid_token(self):
        self.assertIsNotNone(self.verify(self.token()))

    def test_rejected_claims(self):
        for changes in (dict(exp=int(time.time())-1), dict(aud="wrong"),
                        dict(iss="https://wrong.invalid/"), dict(azp="wrong"),
                        dict(scope=""), dict(permissions=[]),
                        dict(gty="client-credentials")):
            with self.subTest(changes=changes):
                self.assertIsNone(self.verify(self.token(**changes)))

    def test_diagnostics_do_not_log_token_or_claim_values(self):
        token = self.token(azp="private-test-client-value")
        with self.assertLogs("solarup.auth", level="WARNING") as logs:
            self.assertIsNone(self.verify(token))
        self.assertIn("client_mismatch", " ".join(logs.output))
        self.assertNotIn(token, " ".join(logs.output))
        self.assertNotIn("private-test-client-value", " ".join(logs.output))
        self.assertNotIn("auth0|test", " ".join(logs.output))

    def test_invalid_signature(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        claims = jwt.decode(self.token(), options={"verify_signature":False})
        self.assertIsNone(self.verify(jwt.encode(claims, other, algorithm="RS256")))
        self.assertIsNone(self.verify("invalid"))

    def test_property_guard_and_tools(self):
        tools = asyncio.run(s.mcp.list_tools())
        for tool in tools:
            self.assertIsNotNone(tool.annotations)
            self.assertIs(tool.annotations.readOnlyHint, True)
            self.assertIs(tool.annotations.destructiveHint, False)
            self.assertIs(tool.annotations.openWorldHint, False)
        self.assertEqual({t.name for t in tools}, {
            "list_properties", "get_search_analytics", "get_site_details",
            "get_sitemaps", "inspect_url_enhanced", "batch_url_inspection",
            "check_indexing_issues", "get_performance_overview",
            "get_advanced_search_analytics", "compare_search_periods",
            "get_search_by_page_query", "list_sitemaps_enhanced",
            "get_sitemap_details"})
        with patch.object(s, "get_gsc_service", side_effect=AssertionError("Unexpected Google API call")) as svc:
            result = asyncio.run(s.get_search_analytics("sc-domain:example.com"))
            self.assertIn("Access denied", result)
            svc.assert_not_called()

    def test_http_discovery_and_missing_token(self):
        with TestClient(s.mcp.streamable_http_app()) as client:
            r = client.get("/.well-known/oauth-protected-resource/mcp")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.json()["resource"], s.RESOURCE)
            self.assertIn(s.ISSUER, r.json()["authorization_servers"])
            r = client.post("/mcp", json={"jsonrpc":"2.0","id":1,"method":"tools/list"},
                            headers={"Accept":"application/json, text/event-stream"})
            self.assertEqual(r.status_code, 401)
            self.assertIn("resource_metadata", r.headers.get("www-authenticate",""))

if __name__ == "__main__":
    unittest.main()
