import os
import unittest
from unittest.mock import patch
import tempfile

import httpx
from github_auth import GitHubOwnerVerifier, owner_id
from wiki_proxy import build_auth

class GitHubAuthTests(unittest.IsolatedAsyncioTestCase):
    async def test_only_owner_is_accepted(self):
        cases = [
            (200, {"id": 123, "login": "renamed-owner"}, "read:user", True),
            (200, {"id": 123, "login": "owner"}, "user", True),
            (200, {"id": 456, "login": "owner"}, "read:user", False),
            (200, {"login": "owner"}, "read:user", False),
            (200, {"id": "123"}, "read:user", False),
            (200, {"id": 123}, "", False),
            (401, {"id": 123}, "read:user", False),
            (500, {"id": 123}, "read:user", False),
        ]
        for status, body, scopes, expected in cases:
            with self.subTest(status=status, body=body, scopes=scopes):
                def api(request):
                    self.assertEqual(str(request.url), "https://api.github.com/user")
                    self.assertEqual(request.headers["Authorization"], "Bearer test-token")
                    return httpx.Response(status, json=body, headers={"X-OAuth-Scopes": scopes})
                async with httpx.AsyncClient(transport=httpx.MockTransport(api)) as client:
                    verifier = GitHubOwnerVerifier("123", http_client=client)
                    token = await verifier.verify_token("test-token")
                    self.assertEqual(token is not None, expected)
                    if token is not None:
                        self.assertEqual(token.claims["sub"], "123")

    def test_invalid_owner_fails_closed(self):
        for value in ("", "0", "-1", "someone", "123,456", " 123", "0123"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    owner_id(value)

    def test_no_methods_fails_closed(self):
        with patch.dict(os.environ, {"MCP_BASE_URL":"https://example.test"}, clear=True):
            with self.assertRaises(ValueError):
                build_auth()

    def test_missing_owner_fails_closed(self):
        with patch.dict(os.environ, {"MCP_BASE_URL":"https://example.test", "GITHUB_CLIENT_ID":"test"}, clear=True):
            with self.assertRaises(ValueError):
                build_auth()

    def test_provider_and_anonymous_denial(self):
        import asyncio
        from fastmcp import FastMCP
        env = {"GITHUB_CLIENT_ID":"test-client",
               "GITHUB_CLIENT_SECRET":"test-secret", "MCP_GITHUB_ALLOWED_USER_ID":"123",
               "MCP_OAUTH_SIGNING_KEY":"x"*64}
        async def check(provider):
            mcp = FastMCP("test", auth=provider)
            @mcp.tool
            def private():
                raise AssertionError("Anonymous caller must never reach the backend")
            app = mcp.http_app(stateless_http=True, json_response=True)
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="https://example.test"
            ) as client:
                for token in ("", "invalid", "github-personal-access-token"):
                    headers = {"Accept":"application/json, text/event-stream"}
                    if token:
                        headers["Authorization"] = "Bearer " + token
                    response = await client.post("/mcp", headers=headers, json={
                        "jsonrpc":"2.0", "id":1, "method":"tools/call",
                        "params":{"name":"private","arguments":{}}})
                    self.assertEqual(response.status_code, 401)
                metadata = await client.get("/.well-known/oauth-authorization-server")
                self.assertEqual(metadata.status_code, 200)
                self.assertIn("S256", metadata.json()["code_challenge_methods_supported"])
        with patch.dict(os.environ, {"MCP_BASE_URL":"https://example.test", **env}, clear=True), tempfile.TemporaryDirectory() as directory:
            provider = build_auth(state_dir=directory, volume_commit=False)
            asyncio.run(check(provider))

if __name__ == "__main__":
    unittest.main()
