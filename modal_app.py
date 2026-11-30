"""Single-owner OAuth front end; upstream speaks stdio, never public HTTP."""
from __future__ import annotations
import os
import re
from pathlib import Path
import modal

from oauth_support import AUTH_VOLUME, APP_NAME, deployed_url

ROOT = Path(__file__).resolve().parent
app = modal.App(APP_NAME)
digest = os.environ.get("UPSTREAM_DIGEST", "")
revision = os.environ.get("DEPLOY_REVISION", "")
if not re.fullmatch(r"sha256:[a-f0-9]{64}", digest):
    raise ValueError("Run scripts/prepare-upstream.sh and export UPSTREAM_DIGEST first")
if modal.is_local() and not (ROOT / "upstream" / "package-lock.json").is_file():
    raise ValueError("Missing verified upstream artifact; run scripts/prepare-upstream.sh")
image = (
    modal.Image.from_registry("node:26-bookworm-slim", add_python="3.12")
    .pip_install("fastmcp==3.4.11", "httpx>=0.27,<1")
    .add_local_dir(str(ROOT / "upstream"), remote_path="/opt/mediawiki", copy=True)
    .run_commands("cd /opt/mediawiki && npm ci --omit=dev --ignore-scripts")
    .add_local_file(str(ROOT / "config.json"), "/opt/mediawiki/config.json", copy=True)
    .env({"UPSTREAM_DIGEST": digest, "DEPLOY_REVISION": revision})
    .add_local_python_source("oauth_support", "passphrase_oauth", "github_auth", "wiki_proxy", "smoke_test", "diagnose_wikis")
)
runtime_secret = modal.Secret.from_name("mediawiki-mcp-auth", required_keys=[
    "FANDOM_BOT_USERNAME", "FANDOM_BOT_PASSWORD"
])

@app.function(image=image, secrets=[runtime_secret], volumes={"/oauth-state": AUTH_VOLUME},
              max_containers=1, min_containers=0, scaledown_window=60,
              cpu=0.5, memory=512, timeout=180, region="us-east")
@modal.concurrent(max_inputs=8)
@modal.asgi_app()
def mcp_web():
    os.environ["MCP_BASE_URL"] = deployed_url()
    from wiki_proxy import build_server, build_auth
    provider = build_auth()
    return build_server(provider).http_app(stateless_http=True, json_response=True)

@app.function(image=image, secrets=[runtime_secret], cpu=0.5, memory=512,
              timeout=240, region="us-east")
def preflight():
    # Isolated temporary OAuth state. Never publishes a wiki edit.
    os.environ["MCP_BASE_URL"] = "https://preflight.invalid"
    import asyncio
    import tempfile
    from smoke_test import run
    from wiki_proxy import build_auth
    with tempfile.TemporaryDirectory() as directory:
        build_auth(state_dir=directory, volume_commit=False)
        asyncio.run(run())
    print("PASS: OAuth, anonymous denial, upstream discovery and both Wiki identities")

@app.function(image=modal.Image.debian_slim(python_version="3.12")
              .env({"UPSTREAM_DIGEST": digest, "DEPLOY_REVISION": revision})
              .add_local_python_source("oauth_support"),
              cpu=0.125, memory=128, timeout=30, region="us-east")
def release_info():
    # Called only via authenticated Modal SDK; not a public web endpoint.
    return {"upstream_digest": os.environ["UPSTREAM_DIGEST"], "revision": os.environ["DEPLOY_REVISION"]}

@app.function(image=image, secrets=[runtime_secret], cpu=0.5, memory=512,
              timeout=300, region="us-east")
def diagnose():
    import asyncio
    from diagnose_wikis import run
    asyncio.run(run())
