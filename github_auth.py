"""GitHub OAuth proxy restricted to one immutable numeric GitHub user ID.

The only upstream permission requested is read:user. GitHub tokens are never
accepted directly at the MCP endpoint: FastMCP validates its own resource-bound
JWT and revalidates the mapped GitHub credential using the owner verifier.
"""
from __future__ import annotations

import base64
import hashlib
import os
from pathlib import Path
import re

import httpx
from fastmcp.server.auth import TokenVerifier
from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.oauth_proxy import OAuthProxy
from mcp.server.auth.provider import TokenError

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

class OwnerOAuthProxy(OAuthProxy):
    async def exchange_authorization_code(self, client, authorization_code):
        # Fail login as well as every later MCP request for non-owners. The SDK
        # checks downstream PKCE before invoking this method. No denied token
        # is returned to the client.
        result = await super().exchange_authorization_code(client, authorization_code)
        if await self.load_access_token(result.access_token) is None:
            raise TokenError("invalid_grant", "GitHub account is not authorized")
        return result

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        result = await super().exchange_refresh_token(client, refresh_token, scopes)
        if await self.load_access_token(result.access_token) is None:
            raise TokenError("invalid_grant", "GitHub account is not authorized")
        return result

def build_github_auth(*, state_dir=None, volume_commit=True):
    from cryptography.fernet import Fernet
    from key_value.aio.stores.filetree import (
        FileTreeStore, FileTreeV1CollectionSanitizationStrategy,
        FileTreeV1KeySanitizationStrategy,
    )
    from key_value.aio.wrappers.encryption import FernetEncryptionWrapper
    from oauth_support import BASE_URL, CommitOnWriteStore

    names = ["GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "MCP_GITHUB_ALLOWED_USER_ID", "MCP_OAUTH_SIGNING_KEY"]
    missing = [name for name in names if not os.environ.get(name, "").strip()]
    if missing:
        raise ValueError("Missing GitHub OAuth configuration: " + ", ".join(missing))
    allowed_id = owner_id(os.environ["MCP_GITHUB_ALLOWED_USER_ID"])
    signing_key = os.environ["MCP_OAUTH_SIGNING_KEY"]
    if len(signing_key) < 32:
        raise ValueError("MCP_OAUTH_SIGNING_KEY must have at least 32 characters")
    # Key, origin and owner namespace isolate state across owners and deployments.
    material = ("mediawiki-mcp-github-v1:" + BASE_URL + ":" + allowed_id + ":" + signing_key).encode()
    encryption_key = base64.urlsafe_b64encode(hashlib.sha256(material).digest())
    root = Path(state_dir or "/oauth-state/github") / hashlib.sha256(material).hexdigest()[:24]
    root.mkdir(parents=True, exist_ok=True)
    store = FileTreeStore(
        data_directory=root,
        key_sanitization_strategy=FileTreeV1KeySanitizationStrategy(root),
        collection_sanitization_strategy=FileTreeV1CollectionSanitizationStrategy(root),
    )
    encrypted = FernetEncryptionWrapper(
        key_value=CommitOnWriteStore(store) if volume_commit else store,
        fernet=Fernet(encryption_key),
    )
    return OwnerOAuthProxy(
        upstream_authorization_endpoint="https://github.com/login/oauth/authorize",
        upstream_token_endpoint="https://github.com/login/oauth/access_token",
        upstream_client_id=os.environ["GITHUB_CLIENT_ID"],
        upstream_client_secret=os.environ["GITHUB_CLIENT_SECRET"],
        token_verifier=GitHubOwnerVerifier(allowed_id),
        base_url=BASE_URL,
        redirect_path="/auth/callback",
        allowed_client_redirect_uris=["https://chatgpt.com/*"],
        forward_pkce=True,
        forward_resource=False,
        client_storage=encrypted,
        jwt_signing_key=signing_key,
        require_authorization_consent=True,
        enable_cimd=True,
        fallback_access_token_expiry_seconds=86400,
        fallback_refresh_token_expiry_seconds=30*86400,
    )
