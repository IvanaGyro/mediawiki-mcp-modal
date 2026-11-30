"""Real upstream read-only checks through an authenticated in-process proxy."""
import base64
import hashlib
import json
import secrets
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import httpx

async def run():
    from oauth_support import base_url
    BASE_URL = base_url()
    from passphrase_oauth import PassphraseOAuthProvider, SCOPE
    from wiki_proxy import build_server

    redirect = "https://chatgpt.com/connector_platform_oauth_redirect"
    resource = BASE_URL + "/mcp"
    password = secrets.token_urlsafe(48)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    with tempfile.TemporaryDirectory() as directory:
        state = Path(directory) / "state.enc"
        provider = PassphraseOAuthProvider(password, state_file=state, volume_commit=False)
        server = build_server(provider)
        asgi = server.http_app(stateless_http=True, json_response=True)
        async with asgi.router.lifespan_context(asgi), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=asgi), base_url=BASE_URL, timeout=120
        ) as client:
            headers = {"Accept": "application/json, text/event-stream"}
            async def rpc(method, params=None, token=None, request_id=1):
                body = {"jsonrpc": "2.0", "id": request_id, "method": method}
                if params is not None:
                    body["params"] = params
                h = dict(headers)
                if token:
                    h["Authorization"] = "Bearer " + token
                return await client.post("/mcp", json=body, headers=h)

            init = {"protocolVersion": "2025-03-26", "capabilities": {},
                    "clientInfo": {"name": "smoke", "version": "1"}}
            assert (await rpc("initialize", init)).status_code == 401
            assert (await rpc("tools/call", {"name":"whoami","arguments":{}}, "invalid")).status_code == 401
            md = (await client.get("/.well-known/oauth-authorization-server")).json()
            assert md["client_id_metadata_document_supported"] and "S256" in md["code_challenge_methods_supported"]
            reg = await client.post("/register", json={
                "client_name":"Wiki smoke","redirect_uris":[redirect],
                "grant_types":["authorization_code","refresh_token"],
                "response_types":["code"],"token_endpoint_auth_method":"none","scope":SCOPE
            })
            reg.raise_for_status()
            client_id = reg.json()["client_id"]
            auth = await client.get("/authorize", params={
                "response_type":"code","client_id":client_id,"redirect_uri":redirect,
                "code_challenge":challenge,"code_challenge_method":"S256",
                "state":"test-state","scope":SCOPE,"resource":resource
            })
            assert auth.status_code == 302
            query = parse_qs(urlparse(auth.headers["location"]).query)
            consent = {"handle":query["handle"][0], "csrf":query["csrf"][0], "decision":"approve"}
            (await client.get(auth.headers["location"])).raise_for_status()
            assert (await client.post("/consent", data={**consent,"passphrase":"wrong"})).status_code == 403
            approved = await client.post("/consent", data={**consent,"passphrase":password})
            assert approved.status_code == 303
            callback = parse_qs(urlparse(approved.headers["location"]).query)
            assert callback["state"] == ["test-state"]
            req = {"grant_type":"authorization_code","client_id":client_id,
                   "code":callback["code"][0],"code_verifier":verifier,"redirect_uri":redirect,"resource":resource}
            issued = await client.post("/token", data=req)
            issued.raise_for_status()
            token = issued.json()["access_token"]
            assert (await client.post("/token", data=req)).status_code in (400,401)
            restored = PassphraseOAuthProvider(password, state_file=state, volume_commit=False)
            assert (await restored.verify_token(token)).resource == resource

            def result(response):
                response.raise_for_status()
                body = response.json()
                assert "error" not in body, "MCP JSON-RPC error"
                return body["result"]

            result(await rpc("initialize", init, token))
            await client.post("/mcp", headers={**headers,"Authorization":"Bearer "+token},
                              json={"jsonrpc":"2.0","method":"notifications/initialized"})
            tools = result(await rpc("tools/list", {}, token))["tools"]
            names = {tool["name"] for tool in tools}
            assert {"get-page","whoami","create-page","update-page"} <= names
            assert not {"add-wiki","remove-wiki"} & names
            for wiki in ("sky-en","sky-zh"):
                info = result(await rpc("tools/call", {"name":"whoami","arguments":{"wiki":wiki,"includeRights":True}}, token))
                assert not info.get("isError"), "whoami failed for "+wiki
                payload = info.get("structuredContent")
                if not payload:
                    payload = json.loads(next(x["text"] for x in info["content"] if x["type"]=="text"))
                # Upstream result envelopes may wrap the object.
                def identity(obj):
                    if isinstance(obj, dict):
                        if "anonymous" in obj:
                            return obj
                        for item in obj.values():
                            found = identity(item)
                            if found is not None:
                                return found
                    if isinstance(obj, list):
                        for item in obj:
                            found = identity(item)
                            if found is not None:
                                return found
                    return None
                user = identity(payload)
                assert user and user["anonymous"] is False, "Bot Password login failed for "+wiki
                assert "edit" in user.get("rights", []), "Missing edit right for "+wiki
                page = result(await rpc("tools/call", {"name":"get-page","arguments":{"wiki":wiki,"title":
                    "Sky: Children of the Light Wiki" if wiki=="sky-en" else "Sky光·遇Wiki"}}, token))
                assert not page.get("isError"), "get-page failed for "+wiki
            renewed = await client.post("/token", data={"grant_type":"refresh_token","client_id":client_id,
                "refresh_token":issued.json()["refresh_token"],"resource":resource})
            renewed.raise_for_status()
            assert await provider.verify_token(renewed.json()["access_token"])
            assert await provider.verify_token(token) is None
