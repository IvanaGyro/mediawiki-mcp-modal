"""Proxy to an upstream child process with only the needed environment."""
import os

def backend_transport():
    from fastmcp.client.transports import StdioTransport
    username = os.environ["FANDOM_BOT_USERNAME"]
    password = os.environ["FANDOM_BOT_PASSWORD"]
    if not username or not password or "@" not in username:
        raise RuntimeError("A Fandom Bot Password username and password are required")
    return StdioTransport(
        command="node",
        args=["/opt/mediawiki/dist/index.js"],
        cwd="/opt/mediawiki",
        env={
            "CONFIG": "/opt/mediawiki/config.json",
            "MCP_TRANSPORT": "stdio",
            "MCP_LOG_LEVEL": "error",
            "FANDOM_BOT_USERNAME": username,
            "FANDOM_BOT_PASSWORD": password,
            "PATH": os.environ["PATH"],
        },
    )

def build_auth(*, state_dir=None, volume_commit=True):
    from pathlib import Path
    from oauth_support import base_url
    from github_auth import GitHubLogin
    from passphrase_oauth import UnifiedOAuthProvider
    github_keys = ("GITHUB_CLIENT_ID", "GITHUB_CLIENT_SECRET", "MCP_GITHUB_ALLOWED_USER_ID")
    values = [os.environ.get(k, "").strip() for k in github_keys]
    github = None
    if any(values):
        missing = [k for k, v in zip(github_keys, values) if not v]
        if missing:
            raise ValueError("Incomplete GitHub OAuth settings: " + ", ".join(missing))
        github = GitHubLogin(*values, base_url=base_url())
    passphrase = os.environ.get("MCP_AUTH_PASSPHRASE") or None
    return UnifiedOAuthProvider(passphrase, github=github, signing_key=os.environ.get("MCP_OAUTH_SIGNING_KEY") or None,
        state_file=Path(state_dir) / "state.enc" if state_dir else None,
        volume_commit=volume_commit)

def build_server(provider):
    from fastmcp.server import create_proxy
    proxy = create_proxy(backend_transport(), name="Sky Fandom Wiki MCP", auth=provider)

    @proxy.custom_route("/consent", methods=["GET", "POST"])
    async def consent(request):
        return await provider.consent(request)

    if provider.github is not None:
        @proxy.custom_route("/auth/callback", methods=["GET"])
        async def github_callback(request):
            return await provider.github_callback(request)

    return proxy
