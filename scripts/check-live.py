"""Check the public endpoint does not expose unauthenticated tools."""
import os
import sys
import time
import httpx

from importlib import import_module
read_release = import_module("modal-release").read_release
base = None
digest = os.environ["UPSTREAM_DIGEST"]
rev = os.environ["DEPLOY_REVISION"]
for attempt in range(8):
    try:
        with httpx.Client(timeout=45) as c:
            release = read_release()
            assert release["upstream_digest"] == digest and release["revision"] == rev
            base = release["url"].rstrip("/")
            res = c.post(base+"/mcp", headers={"Accept":"application/json, text/event-stream"},
                json={"jsonrpc":"2.0","id":1,"method":"tools/list"})
            assert res.status_code == 401
            assert "resource_metadata" in res.headers.get("WWW-Authenticate","")
            md = c.get(base+"/.well-known/oauth-authorization-server")
            md.raise_for_status()
            assert md.json()["issuer"].rstrip("/") == base
            assert "S256" in md.json()["code_challenge_methods_supported"]
            print("Live release and anonymous denial verified")
            sys.exit(0)
    except (httpx.HTTPError, AssertionError, KeyError, ValueError):
        if attempt == 7:
            raise
        time.sleep(5)
