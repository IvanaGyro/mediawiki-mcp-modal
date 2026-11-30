"""Read-only diagnostic: same signed image, region, credentials and proxy as production."""
import asyncio
import json
import secrets
import tempfile
import time
from pathlib import Path

import httpx
from fastmcp import Client
from wiki_proxy import backend_transport

ORIGIN = "https://sky-children-of-the-light.fandom.com"
WIKIS = {"sky-en": ("", "Sky: Children of the Light Wiki", "Alice"),
         "sky-zh": ("/zh", "Sky光·遇Wiki", "爱丽丝")}

def emit(**data):
    print(json.dumps(data, ensure_ascii=False), flush=True)

async def raw(client, wiki, operation, params):
    start = time.monotonic()
    try:
        r = await client.get(ORIGIN + WIKIS[wiki][0] + "/api.php",
                             params={"format":"json","formatversion":2,**params})
        data = r.json() if "json" in r.headers.get("content-type","") else {}
        emit(layer="public-api",wiki=wiki,operation=operation,status=r.status_code,
             seconds=round(time.monotonic()-start,3),bytes=len(r.content),
             api_error=data.get("error",{}).get("code"),cf_mitigated=r.headers.get("cf-mitigated"),
             json=bool(data))
    except Exception as exc:
        emit(layer="public-api",wiki=wiki,operation=operation,error=type(exc).__name__,
             seconds=round(time.monotonic()-start,3))

def find_revision(data):
    if isinstance(data, dict):
        for k,v in data.items():
            if k in ("latestRevisionId","revisionId","revid") and type(v) is int:
                return v
            found = find_revision(v)
            if found:
                return found
    elif isinstance(data,list):
        for v in data:
            found = find_revision(v)
            if found:
                return found
    return None

async def run():
    async with httpx.AsyncClient(timeout=12, follow_redirects=False,
            headers={"User-Agent":"MediaWiki-MCP-Diagnostic/1.0", "Accept":"application/json"}) as client:
        for wiki,(_,title,query) in WIKIS.items():
            await raw(client,wiki,"siteinfo",{"action":"query","meta":"siteinfo","siprop":"general"})
            await raw(client,wiki,"page",{"action":"query","prop":"revisions","titles":title,"rvprop":"ids|content","rvslots":"main"})
            await raw(client,wiki,"search",{"action":"query","list":"search","srsearch":query,"srlimit":3})

    # Exercise the exact production FastMCP proxy over ASGI, with temporary OAuth
    # state and a generated, never-disclosed passphrase. No Wiki write calls.
    from passphrase_oauth import UnifiedOAuthProvider
    from wiki_proxy import build_server
    from urllib.parse import parse_qs, urlsplit
    import base64, hashlib
    base = "https://diagnostic.invalid"
    redirect = "https://chatgpt.com/connector_platform_oauth_redirect"
    password = secrets.token_urlsafe(48)
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    with tempfile.TemporaryDirectory() as directory:
        provider=UnifiedOAuthProvider(password,base_url=base,state_file=Path(directory)/"state.enc",volume_commit=False)
        server=build_server(provider)
        app=server.http_app(stateless_http=True,json_response=True)
        async with app.router.lifespan_context(app), httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url=base) as c:
            reg=await c.post("/register",json={"client_name":"diagnostic","redirect_uris":[redirect],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none","scope":"wiki"})
            reg.raise_for_status()
            cid=reg.json()["client_id"]
            auth=await c.get("/authorize",params={"response_type":"code","client_id":cid,"redirect_uri":redirect,"code_challenge":challenge,"code_challenge_method":"S256","state":"diagnostic","scope":"wiki","resource":base+"/mcp"})
            q=parse_qs(urlsplit(auth.headers["location"]).query)
            (await c.get(auth.headers["location"])).raise_for_status()
            approved=await c.post("/consent",data={"handle":q["handle"][0],"csrf":q["csrf"][0],"decision":"approve","passphrase":password})
            code=parse_qs(urlsplit(approved.headers["location"]).query)["code"][0]
            issued=await c.post("/token",data={"grant_type":"authorization_code","client_id":cid,"code":code,"code_verifier":verifier,"redirect_uri":redirect,"resource":base+"/mcp"})
            issued.raise_for_status()
            headers={"Accept":"application/json, text/event-stream","Authorization":"Bearer "+issued.json()["access_token"]}
            counter=0
            async def rpc(method,params=None):
                nonlocal counter
                counter+=1
                return await c.post("/mcp",headers=headers,json={"jsonrpc":"2.0","id":counter,"method":method,"params":params or {}})
            (await rpc("initialize",{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"diagnostic","version":"1"}})).raise_for_status()
            async def call(wiki,name,arguments):
                start=time.monotonic()
                try:
                    response=await asyncio.wait_for(rpc("tools/call",{"name":name,"arguments":{"wiki":wiki,**arguments}}),timeout=22)
                    response.raise_for_status()
                    body=response.json()
                    data=body.get("result",{})
                    # Never print tool contents or credentials. Only report error
                    # categories, elapsed time and response size.
                    problem=bool("error" in body or data.get("isError"))
                    summary=str(data.get("content","")).lower() if problem else ""
                    category=next((x for x in ("timeout","timed out","deadline","429","403","cloudflare","assertuserfailed","not found","permission") if x in summary),None)
                    emit(layer="mcp-proxy",wiki=wiki,operation=name,seconds=round(time.monotonic()-start,3),
                         ok=not problem,bytes=len(response.content),category=category)
                    payload=data.get("structuredContent")
                    if not payload:
                        for item in data.get("content",[]):
                            if item.get("type")=="text":
                                try:
                                    payload=json.loads(item["text"])
                                    break
                                except (ValueError,KeyError):
                                    pass
                    return payload
                except Exception as exc:
                    emit(layer="mcp-proxy",wiki=wiki,operation=name,seconds=round(time.monotonic()-start,3),error=type(exc).__name__)
                    return None
            for wiki,(_,title,query) in WIKIS.items():
                page=await call(wiki,"get-page",{"title":title})
                revision=find_revision(page)
                if revision:
                    await call(wiki,"get-revision",{"revisionId":revision})
                await call(wiki,"search-page",{"query":query,"limit":3})
            for wiki,(_,title,query) in WIKIS.items():
                await call(wiki,"get-page",{"title":title})
