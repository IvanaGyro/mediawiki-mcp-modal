"""GitHub identity verification and browser sign-in for the shared OAuth issuer."""
from __future__ import annotations

import hashlib
import base64
import secrets
from urllib.parse import urlencode
import re

import httpx
from fastmcp.server.auth import TokenVerifier
from fastmcp.server.auth.auth import AccessToken

def owner_id(value: str) -> str:
    if not re.fullmatch(r"[1-9][0-9]*", value):
        raise ValueError("MCP_GITHUB_ALLOWED_USER_ID must be one positive numeric GitHub user ID")
    return value

class GitHubOwnerVerifier(TokenVerifier):
    def __init__(self, allowed_id: str, *, http_client=None):
        super().__init__(required_scopes=["read:user"])
        self.allowed_id = owner_id(allowed_id)
        self.http_client = http_client

    async def verify_token(self, token: str) -> AccessToken | None:
        # No positive-result caching: recheck identity and revocation on every request.
        async def verify(client):
            response = await client.get(
                "https://api.github.com/user",
                headers={"Authorization": "Bearer " + token,
                         "Accept": "application/vnd.github+json",
                         "User-Agent": "mediawiki-mcp-modal"},
                follow_redirects=False,
            )
            if response.status_code != 200:
                return None
            data = response.json()
            # Never trust the login name, a client-provided ID, or an unverified JWT.
            if type(data.get("id")) is not int or str(data["id"]) != self.allowed_id:
                return None
            scopes = {s.strip() for s in response.headers.get("X-OAuth-Scopes", "").split(",")}
            if not scopes.intersection({"read:user", "user"}):
                return None
            return AccessToken(token=token, client_id=self.allowed_id, scopes=["read:user"],
                               claims={"sub": self.allowed_id, "login": data.get("login")})
        try:
            if self.http_client is not None:
                return await verify(self.http_client)
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                return await verify(client)
        except (httpx.HTTPError, ValueError, TypeError, AttributeError):
            return None


class GitHubLogin:
    def __init__(self, client_id, client_secret, allowed_id, *, base_url, http_client=None):
        self.client_id = client_id
        self.client_secret = client_secret
        self.callback = base_url + "/auth/callback"
        self.verifier = GitHubOwnerVerifier(allowed_id, http_client=http_client)
        self.http_client = http_client

    def begin(self, state):
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        url = "https://github.com/login/oauth/authorize?" + urlencode({
            "client_id": self.client_id, "redirect_uri": self.callback,
            "scope": "read:user", "state": state, "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        return url, verifier

    async def exchange(self, code, verifier):
        async def request(client):
            response = await client.post("https://github.com/login/oauth/access_token",
                data={"client_id": self.client_id, "client_secret": self.client_secret,
                      "code": code, "redirect_uri": self.callback, "code_verifier": verifier},
                headers={"Accept": "application/json"}, follow_redirects=False)
            if response.status_code != 200:
                return None
            data = response.json()
            token = data.get("access_token")
            if not isinstance(token, str) or not token or data.get("error"):
                return None
            return token if await self.verifier.verify_token(token) is not None else None
        try:
            if self.http_client is not None:
                return await request(self.http_client)
            async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
                return await request(client)
        except (httpx.HTTPError, ValueError, TypeError, AttributeError):
            return None
