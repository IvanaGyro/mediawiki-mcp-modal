import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile, readdir } from "node:fs/promises";
import { test } from "node:test";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { exportJWK, generateKeyPair, SignJWT } from "jose";

const origin = "https://mcp.example.com";
const wikiOrigin = "https://wiki.example.com";
const issuer = "https://team.cloudflareaccess.com";
const callback = "https://chatgpt.com/mcp/callback";
const verifier = "proof-of-key-example-for-workers-tests-123456";
const passphrase = "local-integration-passphrase-test-only";
const headers = { "Content-Type": "application/json", Accept: "application/json, text/event-stream" };
const bundle = ".wrangler/bundle";

async function rpcPayload(response) {
  if (!response.headers.get("Content-Type")?.includes("text/event-stream")) return response.json();
  const content = await response.text();
  const messages = content.split("\n").filter((line) => line.startsWith("data: "))
    .map((line) => JSON.parse(line.slice(6)));
  const payload = messages.find((message) => message.id === 1);
  assert(payload, content);
  return payload;
}

test("workerd verifies identity and serves the upstream MCP", async (t) => {
  const logo = (await readdir(bundle)).find((name) => name.endsWith("-logo.png"));
  assert(logo);
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...await exportJWK(publicKey), kid: "test-key", alg: "RS256" };
  const wikiCalls = [];
  const options = {
    modules: [{ type: "ESModule", path: `${bundle}/index.js` }, { type: "Data", path: `${bundle}/${logo}` }],
    compatibilityDate: "2026-12-19",
    compatibilityFlags: ["nodejs_compat", "global_fetch_strictly_public"],
    kvNamespaces: ["OAUTH_KV"],
    durableObjects: { LOGIN_STATE: { className: "LoginState", useSQLite: true } },
    bindings: {
      MCP_PUBLIC_ORIGIN: origin,
      WIKI_CONFIG_JSON: JSON.stringify({
        defaultWiki: "localized",
        wikis: {
          english: { sitename: "English", server: wikiOrigin, articlepath: "/wiki", scriptpath: "" },
          localized: { sitename: "Localized", server: wikiOrigin, articlepath: "/l/wiki", scriptpath: "/l" },
        },
      }),
      FANDOM_BOT_USERNAME: "Test@Bot", FANDOM_BOT_PASSWORD: "test-only",
      MCP_AUTH_PASSPHRASE: passphrase,
      GITHUB_CLIENT_ID: "github-client", GITHUB_CLIENT_SECRET: "github-secret", MCP_GITHUB_ALLOWED_USER_ID: "12345",
      CLOUDFLARE_ACCESS_TEAM_DOMAIN: issuer, CLOUDFLARE_ACCESS_AUD: "access-app",
      CLOUDFLARE_ACCESS_ALLOWED_EMAIL: "owner@example.com",
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      if (url.href === issuer + "/cdn-cgi/access/certs") return Response.json({ keys: [jwk] });
      if (url.href === "https://github.com/login/oauth/access_token") {
        assert(new URLSearchParams(await request.text()).get("code_verifier"));
        return Response.json({ access_token: "test-token" });
      }
      if (url.href === "https://api.github.com/user") {
        assert.equal(request.headers.get("Authorization"), "Bearer test-token");
        return Response.json({ id: 12345 });
      }
      assert.equal(url.origin, wikiOrigin);
      assert(!request.headers.has("Authorization"));
      const params = request.method !== "POST" ? url.searchParams
        : request.headers.get("Content-Type")?.startsWith("multipart/form-data")
          ? await request.formData() : new URLSearchParams(await request.text());
      const action = params.get("action");
      const cookie = request.headers.get("Cookie") ?? "";
      const loggedIn = cookie.includes("wikiSession=authed") && cookie.includes("wikiMarker=extra");
      wikiCalls.push({ path: url.pathname, action, loggedIn, text: params.get("text") });
      if (action === "login") {
        assert.equal(params.get("lgname"), "Test@Bot");
        const response = Response.json({ login: { result: "Success", lgusername: "Test" } });
        response.headers.append("Set-Cookie", "wikiSession=authed; Path=/; Secure");
        response.headers.append("Set-Cookie", "wikiMarker=extra; Path=/; Secure");
        return response;
      }
      if (action === "edit") {
        assert(loggedIn);
        assert.equal(params.get("token"), "csrf-token");
        return Response.json({ edit: { result: "Success", newrevid: 18, title: params.get("title") } });
      }
      const query = {
        tokens: { logintoken: "login-token", csrftoken: "csrf-token" },
        userinfo: { id: loggedIn ? 42 : 0, name: loggedIn ? "Test" : "Anonymous",
          ...(loggedIn ? {} : { anon: true }), groups: ["user"], rights: ["read", "edit", "createpage", "writeapi"] },
        general: { sitename: "Example", server: wikiOrigin, articlepath: "/wiki/$1", scriptpath: "",
          lang: "en", case: "first-letter", generator: "MediaWiki 1.43.0" },
        namespaces: { 0: { id: 0, "*": "", name: "", case: "first-letter" }, 6: { id: 6, "*": "File", name: "File", canonical: "File" } },
        namespacealiases: [], extensions: [], magicwords: [],
      };
      if (params.has("titles")) query.pages = [{ pageid: 12, ns: 0, title: params.get("titles"), revisions: [
        { revid: 17, parentid: 16, slots: { main: { content: "test content" } } },
      ] }];
      return Response.json({ batchcomplete: true, query });
    },
  };
  const mf = new Miniflare(convertV4MiniflareOptions(options));
  t.after(() => mf.dispose());
  const call = (path, options = {}) => mf.dispatchFetch(origin + path, { ...options, redirect: "manual" });
  const rpc = (method, params, token) => call("/mcp", {
    method: "POST", headers: { ...headers, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const bundledLogo = await readFile(`${bundle}/${logo}`);
  const defaultIcon = await call("/logo.png");
  assert.equal(defaultIcon.status, 200);
  assert.equal(defaultIcon.headers.get("Content-Type"), "image/png");
  assert.deepEqual(Buffer.from(await defaultIcon.arrayBuffer()), bundledLogo);
  const logoHead = await call("/logo.png", { method: "HEAD" });
  assert.equal(Number(logoHead.headers.get("Content-Length")), bundledLogo.byteLength);
  assert.equal((await logoHead.arrayBuffer()).byteLength, 0);

  const customPng = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRscAAAAASUVORK5CYII=";
  const custom = new Miniflare(convertV4MiniflareOptions({
    ...options,
    bindings: { ...options.bindings, MCP_ICON_PNG_BASE64: customPng },
  }));
  t.after(() => custom.dispose());
  const overridden = await custom.dispatchFetch(origin + "/logo.png");
  assert.equal(overridden.headers.get("Content-Type"), "image/png");
  assert.deepEqual(Buffer.from(await overridden.arrayBuffer()), Buffer.from(customPng, "base64"));

  const anonymous = await rpc("tools/list", {});
  assert.equal(anonymous.status, 401, await anonymous.clone().text());
  assert.match(anonymous.headers.get("WWW-Authenticate"), /resource_metadata/);
  const meta = await call("/.well-known/oauth-protected-resource/mcp");
  assert.equal(meta.status, 200);
  assert.equal((await meta.json()).resource, `${origin}/mcp`);
  const register = (destination) => call("/register", {
    method: "POST", headers, body: JSON.stringify({
      client_name: "Local test", redirect_uris: [destination],
      token_endpoint_auth_method: "none", grant_types: ["authorization_code", "refresh_token"],
    }),
  });
  assert.equal((await register("https://example.com/callback")).status, 400);
  const registration = await register(callback);
  assert.equal(registration.status, 201, await registration.clone().text());
  const { client_id } = await registration.json();
  async function start() {
    const result = await call(`/authorize?${new URLSearchParams({
      client_id, response_type: "code", redirect_uri: callback, resource: `${origin}/mcp`,
      scope: "wiki", state: "client-state", code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    })}`);
    assert.equal(result.status, 200, await result.clone().text());
    const markup = await result.text();
    assert.match(markup, /src="\/logo\.png"/);
    assert.match(markup, /Continue with GitHub/);
    assert.match(markup, /Continue with Cloudflare Access/);
    const state = markup.match(/name="state" value="([^"]+)"/)[1];
    return { state, cookie: result.headers.get("Set-Cookie").split(";")[0] };
  }
  const select = ({ state, cookie }, method, fields = {}) => call("/auth/select", {
    method: "POST", headers: { Cookie: cookie, Origin: origin },
    body: new URLSearchParams({ method, state, ...fields }),
  });
  async function navigationTarget(response) {
    assert.equal(response.status, 200, await response.clone().text());
    assert.match(response.headers.get("Content-Security-Policy"), /form-action 'self'/);
    assert.equal(response.headers.get("Location"), null);
    const page = await response.text();
    const target = page.match(/<meta http-equiv="refresh" content="0; url=([^"]+)">/)?.[1];
    assert(target, page);
    assert(page.includes(`<a href="${target}">Continue sign-in</a>`));
    return new URL(target.replaceAll("&amp;", "&"));
  }
  async function exchange(consent) {
    const returned = consent.status === 303
      ? new URL(consent.headers.get("Location"))
      : await navigationTarget(consent);
    assert.equal(returned.searchParams.get("state"), "client-state");
    const form = {
      client_id, grant_type: "authorization_code", redirect_uri: callback,
      code: returned.searchParams.get("code"), code_verifier: verifier, resource: `${origin}/mcp`,
    };
    const issue = await call("/token", { method: "POST", body: new URLSearchParams(form) });
    assert.equal(issue.status, 200, await issue.clone().text());
    return { ...await issue.json(), form };
  }
  const { access_token, refresh_token, form } = await exchange(await select(await start(), "passphrase", { passphrase }));
  const initialized = await rpc("initialize", {
    protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "test", version: "1.0.0" },
  }, access_token);
  assert.equal(initialized.status, 200, await initialized.clone().text());
  const expectedIcons = [{ src: origin + "/logo.png", mimeType: "image/png" }];
  const initialization = await rpcPayload(initialized);
  assert.deepEqual(initialization.result.serverInfo.icons, expectedIcons);
  const list = await rpc("tools/list", {}, access_token);
  assert.equal(list.status, 200, await list.clone().text());
  const tools = (await rpcPayload(list)).result.tools;
  assert(tools.some((tool) => tool.name === "whoami"));
  assert(tools.every((tool) => JSON.stringify(tool.icons) === JSON.stringify(expectedIcons)));
  for (const key of ["english", "localized"]) {
    const response = await rpc("tools/call", { name: "whoami", arguments: { wiki: key, includeRights: true } }, access_token);
    const detail = await rpcPayload(response);
    assert(!detail.result.isError, JSON.stringify(detail));
    assert.match(JSON.stringify(detail), /"anonymous":false/);
  }
  assert(wikiCalls.some(({ path, loggedIn }) => path === "/api.php" && loggedIn));
  assert(wikiCalls.some(({ path, loggedIn }) => path === "/l/api.php" && loggedIn));
  const edit = await rpc("tools/call", {
    name: "create-page", arguments: { wiki: "english", title: "Mock test page", source: "a test edit" },
  }, access_token);
  const editResult = await rpcPayload(edit);
  assert(!editResult.result.isError, JSON.stringify(editResult));
  assert(wikiCalls.some(({ action, loggedIn }) => action === "edit" && loggedIn));
  const longerText = "multipart test ".repeat(700);
  const largeEdit = await rpc("tools/call", {
    name: "create-page", arguments: { wiki: "localized", title: "Mock multipart page", source: longerText },
  }, access_token);
  const multipart = await rpcPayload(largeEdit);
  assert(!multipart.result.isError, JSON.stringify(multipart));
  assert(wikiCalls.some(({ action, text }) => action === "edit" && text === longerText));
  const renewed = await call("/token", {
    method: "POST", body: new URLSearchParams({ client_id, grant_type: "refresh_token", refresh_token, resource: `${origin}/mcp` }),
  });
  assert.equal(renewed.status, 200, await renewed.clone().text());
  assert.equal((await call("/token", { method: "POST", body: new URLSearchParams(form) })).status, 400);

  const gh = await start();
  const github = await select(gh, "github");
  assert.equal((await navigationTarget(github)).hostname, "github.com");
  const ghToken = await exchange(await call(`/auth/github?state=${gh.state}&code=mock`, { headers: { Cookie: gh.cookie } }));
  assert.equal((await rpc("tools/list", {}, ghToken.access_token)).status, 200);

  const cf = await start();
  assert.equal((await navigationTarget(await select(cf, "cloudflare"))).href, `${origin}/auth/cloudflare`);
  const signed = await new SignJWT({ email: "owner@example.com" })
    .setProtectedHeader({ alg: "RS256", kid: "test-key" }).setIssuer(issuer)
    .setAudience("access-app").setSubject("access-owner").setExpirationTime("5m").sign(privateKey);
  const assertion = (value) => call("/auth/cloudflare", { headers: { Cookie: cf.cookie, "Cf-Access-Jwt-Assertion": value } });
  assert.equal((await assertion("unsigned")).status, 403);
  const accessToken = await exchange(await assertion(signed));
  assert.equal((await rpc("tools/list", {}, accessToken.access_token)).status, 200);
});
