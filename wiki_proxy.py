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
    mode = os.environ.get("MCP_AUTH_MODE", "passphrase").strip().lower()
    if mode == "github":
        from github_auth import build_github_auth
        return build_github_auth(state_dir=state_dir, volume_commit=volume_commit)
    if mode == "passphrase":
        from passphrase_oauth import PassphraseOAuthProvider
        return PassphraseOAuthProvider(
            passphrase=os.environ.get("MCP_AUTH_PASSPHRASE", ""),
            state_file=Path(state_dir) / "passphrase-state.enc" if state_dir else None,
            volume_commit=volume_commit,
        )
    raise ValueError("MCP_AUTH_MODE must be github or passphrase")

def build_server(provider):
    from fastmcp.server import create_proxy
    from starlette.responses import JSONResponse
    proxy = create_proxy(backend_transport(), name="Sky Fandom Wiki MCP", auth=provider)

    # The GitHub OAuthProxy supplies its own consent route.
    from passphrase_oauth import PassphraseOAuthProvider
    if isinstance(provider, PassphraseOAuthProvider):
        @proxy.custom_route("/consent", methods=["GET", "POST"])
        async def consent(request):
            return await provider.consent(request)

    @proxy.custom_route("/healthz", methods=["GET"])
    async def health(request):
        return JSONResponse({
            "status": "ok",
            "upstream_digest": os.environ["UPSTREAM_DIGEST"],
            "revision": os.environ["DEPLOY_REVISION"],
        }, headers={"Cache-Control": "no-store"})

    return proxy
