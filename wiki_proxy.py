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

def build_server(provider):
    from fastmcp.server import create_proxy
    from starlette.responses import JSONResponse
    proxy = create_proxy(backend_transport(), name="Sky Fandom Wiki MCP", auth=provider)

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
