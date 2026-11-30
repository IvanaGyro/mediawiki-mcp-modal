"""Exercise both sign-in choices through one real MCP OAuth issuer."""
import base64
import hashlib
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import httpx
from fastmcp import FastMCP
from github_auth import GitHubLogin
from passphrase_oauth import UnifiedOAuthProvider, SCOPE, _supported_callback
from wiki_proxy import build_auth

BASE = "https://example.test"
REDIRECT = "https://chatgpt.com/connector_platform_oauth_redirect"
PASSWORD = "test-password-" + "x"*48
KEY = "test-key-" + "y"*48

class UnifiedTests(unittest.IsolatedAsyncioTestCase):
    async def test_gemini_registration_and_authorization(self):
        callbacks = [f"https://{host}/{prefix}/test"
            for host in ("oauth-redirect.googleusercontent.com",
                         "oauth-redirect-test.googleusercontent.com",
                         "oauth-redirect-sandbox.googleusercontent.com")
            for prefix in ("r", "a")]
        for uri in callbacks:
            self.assertTrue(_supported_callback(uri))
        for uri in ("https://oauth-redirect.googleusercontent.com.evil.test/r/x",
                    "https://oauth-redirect.googleusercontent.com/other/x",
                    "http://oauth-redirect.googleusercontent.com/r/x",
                    "https://evil.test/r/x"):
            self.assertFalse(_supported_callback(uri))
        with tempfile.TemporaryDirectory() as d:
            provider = UnifiedOAuthProvider(PASSWORD,base_url=BASE,state_file=Path(d)/"s.enc",volume_commit=False)
            mcp = FastMCP("test",auth=provider)
            @mcp.custom_route("/consent",methods=["GET","POST"])
            async def consent(request):
                return await provider.consent(request)
            app = mcp.http_app(stateless_http=True,json_response=True)
            async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app),base_url=BASE
            ) as c:
                reg = await c.post("/register",json={"client_name":"Gemini","redirect_uris":callbacks,
                    "grant_types":["authorization_code","refresh_token"],"response_types":["code"],
                    "token_endpoint_auth_method":"client_secret_post","scope":SCOPE})
                self.assertIn(reg.status_code,(200,201),reg.text)
                cid,secret = reg.json()["client_id"],reg.json()["client_secret"]
                verifier = secrets.token_urlsafe(48)
                challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                auth = await c.get("/authorize",params={"response_type":"code","client_id":cid,
                    "redirect_uri":callbacks[0],"code_challenge":challenge,"code_challenge_method":"S256",
                    "state":"gemini","scope":SCOPE})
                self.assertEqual(auth.status_code,302,auth.text)
                q = parse_qs(urlsplit(auth.headers["location"]).query)
                self.assertEqual((await c.get(auth.headers["location"])).status_code,200)
                consent_response = await c.post("/consent",data={"handle":q["handle"][0],"csrf":q["csrf"][0],
                    "decision":"approve","passphrase":PASSWORD})
                self.assertEqual(consent_response.status_code,303,consent_response.text)
                redirect = urlsplit(consent_response.headers["location"])
                self.assertEqual(redirect.hostname,"oauth-redirect.googleusercontent.com")
                code = parse_qs(redirect.query)["code"][0]
                token = await c.post("/token",data={"grant_type":"authorization_code","client_id":cid,
                    "client_secret":secret,"code":code,"redirect_uri":callbacks[0],"code_verifier":verifier})
                self.assertEqual(token.status_code,200,token.text)
                self.assertIsNotNone(await provider.verify_token(token.json()["access_token"]))

    def test_config_combinations(self):
        gh = {"GITHUB_CLIENT_ID":"client", "GITHUB_CLIENT_SECRET":"secret",
              "MCP_GITHUB_ALLOWED_USER_ID":"123"}
        for env, expected in [
            ({"MCP_AUTH_PASSPHRASE":PASSWORD}, (True,False)),
            (gh, (False,True)),
            ({**gh,"MCP_OAUTH_SIGNING_KEY":KEY}, (False,True)),
            ({"MCP_AUTH_PASSPHRASE":PASSWORD,"MCP_OAUTH_SIGNING_KEY":KEY}, (True,False)),
            ({**gh,"MCP_AUTH_PASSPHRASE":PASSWORD}, (True,True)),
        ]:
            with patch.dict(os.environ, {"MCP_BASE_URL":BASE, **env}, clear=True), tempfile.TemporaryDirectory() as d:
                provider = build_auth(state_dir=d, volume_commit=False)
                self.assertEqual((provider._passphrase_digest is not None, provider.github is not None), expected)

    async def test_key_derivation_and_legacy_compatibility(self):
        from cryptography.fernet import Fernet, InvalidToken
        import json
        github = GitHubLogin("client","secret","123",base_url=BASE)
        for password in (None, PASSWORD):
            with self.subTest(password_enabled=password is not None), tempfile.TemporaryDirectory() as d:
                path = Path(d)/"state.enc"
                first = UnifiedOAuthProvider(password,base_url=BASE,github=github,state_file=path,volume_commit=False)
                first._github_sessions["example"] = {"credential":"test-token","expires_at":9999999999}
                await first._persist()
                second = UnifiedOAuthProvider(password,base_url=BASE,github=github,state_file=path,volume_commit=False)
                self.assertEqual(second._github_sessions,first._github_sessions)
                self.assertNotIn(b"test-token",path.read_bytes())
                changed = GitHubLogin("client","changed-secret","123",base_url=BASE)
                with self.assertRaises(RuntimeError):
                    UnifiedOAuthProvider(password,base_url=BASE,github=changed,state_file=path,volume_commit=False)
        # Previously configured explicit keys retain their original encryption.
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"state.enc"
            old_material = "mediawiki-unified-oauth-v1:" + BASE + ":123:" + KEY + ":no-passphrase"
            old_cipher = Fernet(base64.urlsafe_b64encode(hashlib.sha256(old_material.encode()).digest()))
            path.write_bytes(old_cipher.encrypt(json.dumps({"schema":1}).encode()))
            UnifiedOAuthProvider(None,base_url=BASE,github=github,signing_key=KEY,state_file=path,volume_commit=False)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/"state.enc"
            legacy = Fernet(base64.urlsafe_b64encode(hashlib.sha256(("mediawiki-selfhosted-oauth-state-v1:"+PASSWORD).encode()).digest()))
            path.write_bytes(legacy.encrypt(json.dumps({"schema":1}).encode()))
            UnifiedOAuthProvider(PASSWORD,base_url=BASE,state_file=path,volume_commit=False)
        with self.assertRaises(ValueError):
            UnifiedOAuthProvider(None,base_url=BASE,github=github,signing_key="short",volume_commit=False)

    async def test_both_methods_and_github_revocation(self):
        github_users = {"owner-token":123,"other-token":456}
        exchanged = []
        def fake_github(request):
            if request.url.host == "github.com":
                self.assertEqual(request.url.path,"/login/oauth/access_token")
                data = parse_qs(request.content.decode())
                self.assertEqual(data["client_secret"],["secret"])
                self.assertEqual(data["redirect_uri"],[BASE+"/auth/callback"])
                self.assertGreaterEqual(len(data["code_verifier"][0]),43)
                exchanged.append(data["code"][0])
                return httpx.Response(200,json={"access_token":data["code"][0]+"-token"})
            self.assertEqual(str(request.url),"https://api.github.com/user")
            token = request.headers["Authorization"].removeprefix("Bearer ")
            if token not in github_users:
                return httpx.Response(401,json={})
            return httpx.Response(200,json={"id":github_users[token],"login":"any-name"},
                                  headers={"X-OAuth-Scopes":"read:user"})
        async with httpx.AsyncClient(transport=httpx.MockTransport(fake_github)) as upstream:
            github = GitHubLogin("client","secret","123",base_url=BASE,http_client=upstream)
            with tempfile.TemporaryDirectory() as d:
                path = Path(d)/"state.enc"
                provider = UnifiedOAuthProvider(PASSWORD,base_url=BASE,github=github,
                                                state_file=path,volume_commit=False)
                mcp = FastMCP("test",auth=provider)
                @mcp.custom_route("/consent",methods=["GET","POST"])
                async def consent(request):
                    return await provider.consent(request)
                @mcp.custom_route("/auth/callback",methods=["GET"])
                async def callback(request):
                    return await provider.github_callback(request)
                @mcp.tool
                def private() -> str:
                    return "owner only"
                app = mcp.http_app(stateless_http=True,json_response=True)
                async with app.router.lifespan_context(app), httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=app),base_url=BASE
                ) as client:
                    md = (await client.get("/.well-known/oauth-authorization-server")).json()
                    self.assertTrue(md["client_id_metadata_document_supported"])
                    reg = await client.post("/register",json={
                        "client_name":"test","redirect_uris":[REDIRECT],
                        "grant_types":["authorization_code","refresh_token"],
                        "response_types":["code"],"token_endpoint_auth_method":"none","scope":SCOPE})
                    self.assertIn(reg.status_code,(200,201),reg.text)
                    cid = reg.json()["client_id"]

                    async def begin():
                        verifier = secrets.token_urlsafe(48)
                        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
                        auth = await client.get("/authorize",params={
                            "response_type":"code","client_id":cid,"redirect_uri":REDIRECT,
                            "code_challenge":challenge,"code_challenge_method":"S256",
                            "state":"client-state","scope":SCOPE,"resource":BASE+"/mcp"})
                        self.assertEqual(auth.status_code,302,auth.text)
                        query = parse_qs(urlsplit(auth.headers["location"]).query)
                        screen = await client.get(auth.headers["location"])
                        self.assertEqual(screen.status_code,200)
                        self.assertIn("Sign in with GitHub",screen.text)
                        self.assertIn("Private passphrase",screen.text)
                        return {"handle":query["handle"][0],"csrf":query["csrf"][0]},verifier

                    async def issue(approved,verifier):
                        self.assertEqual(approved.status_code,303,approved.text)
                        callback = parse_qs(urlsplit(approved.headers["location"]).query)
                        self.assertEqual(callback["state"],["client-state"])
                        request = {"grant_type":"authorization_code","client_id":cid,
                                   "code":callback["code"][0],"code_verifier":verifier,
                                   "redirect_uri":REDIRECT,"resource":BASE+"/mcp"}
                        bad = await client.post("/token",data={**request,"code_verifier":"z"*48})
                        self.assertIn(bad.status_code,(400,401))
                        result = await client.post("/token",data=request)
                        self.assertEqual(result.status_code,200,result.text)
                        self.assertIn((await client.post("/token",data=request)).status_code,(400,401))
                        return result.json()

                    async def github_signin(code):
                        form,verifier = await begin()
                        response = await client.post("/consent",data={**form,"decision":"github"})
                        self.assertEqual(response.status_code,303)
                        url = urlsplit(response.headers["location"])
                        self.assertEqual(url.hostname,"github.com")
                        query = parse_qs(url.query)
                        self.assertEqual(query["scope"],["read:user"])
                        self.assertEqual(query["code_challenge_method"],["S256"])
                        self.assertEqual((await client.get("/auth/callback",params={"state":"wrong","code":code})).status_code,403)
                        params = {"state":query["state"][0],"code":code}
                        response = await client.get("/auth/callback",params=params)
                        self.assertEqual((await client.get("/auth/callback",params=params)).status_code,403)
                        return response,verifier

                    denied,_ = await github_signin("other")
                    self.assertEqual(denied.status_code,403)
                    approved,verifier = await github_signin("owner")
                    github_tokens = await issue(approved,verifier)
                    self.assertTrue((await provider.verify_token(github_tokens["access_token"])).subject.startswith("github:"))

                    form,verifier = await begin()
                    self.assertEqual((await client.post("/consent",data={**form,"decision":"approve","passphrase":"wrong"})).status_code,403)
                    approved = await client.post("/consent",data={**form,"decision":"approve","passphrase":PASSWORD})
                    pass_tokens = await issue(approved,verifier)
                    self.assertEqual((await provider.verify_token(pass_tokens["access_token"])).subject,"mediawiki-owner")
                    restored = UnifiedOAuthProvider(PASSWORD,base_url=BASE,github=github,
                                                     state_file=path,volume_commit=False)
                    self.assertIsNotNone(await restored.verify_token(github_tokens["access_token"]))
                    self.assertIsNotNone(await restored.verify_token(pass_tokens["access_token"]))
                    # The upstream credential must not be stored in plaintext.
                    self.assertNotIn(b"owner-token",path.read_bytes())
                    del github_users["owner-token"]
                    self.assertIsNone(await provider.verify_token(github_tokens["access_token"]))
                    self.assertIsNotNone(await provider.verify_token(pass_tokens["access_token"]))
                    denied_refresh = await client.post("/token",data={"grant_type":"refresh_token",
                         "client_id":cid,"refresh_token":github_tokens["refresh_token"],"resource":BASE+"/mcp"})
                    self.assertIn(denied_refresh.status_code,(400,401),denied_refresh.text)
                    refreshed = await client.post("/token",data={"grant_type":"refresh_token",
                         "client_id":cid,"refresh_token":pass_tokens["refresh_token"],"resource":BASE+"/mcp"})
                    self.assertEqual(refreshed.status_code,200,refreshed.text)
                    self.assertIsNone(await provider.verify_token(pass_tokens["access_token"]))
                    self.assertIsNotNone(await provider.verify_token(refreshed.json()["access_token"]))
                    self.assertEqual(exchanged,["other","owner"])

if __name__ == "__main__":
    unittest.main()
