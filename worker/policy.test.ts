import assert from "node:assert/strict";
import test from "node:test";
import { configuredWikis, identityMethods, type Bindings } from "./config.ts";
import { approvedClientId, approvedRedirect } from "./policy.ts";
import { allowedOutbound, withAllowedOrigins } from "./transport.ts";

test("Wiki bindings own names, paths, and defaults", () => {
  const env = {
    WIKI_CONFIG_JSON: JSON.stringify({
      defaultWiki: "primary",
      wikis: { primary: { sitename: "Example", server: "https://wiki.example.com", articlepath: "/wiki", scriptpath: "/w" } },
    }),
    FANDOM_BOT_USERNAME: "User@Worker",
    FANDOM_BOT_PASSWORD: "test-password",
  } as Bindings;
  const config = configuredWikis(env);
  assert.deepEqual(Object.keys(config.wikis), ["primary"]);
  assert.equal(config.defaultWiki, "primary");
  assert.equal(config.allowWikiManagement, false);
  assert.equal(config.wikis.primary.password, "test-password");
  assert.throws(() => configuredWikis({ ...env, WIKI_CONFIG_JSON: '{"defaultWiki":"missing","wikis":{}}' }));
});

test("client redirects and metadata are limited to approved hosts and paths", () => {
  assert(approvedRedirect("https://chatgpt.com/connector/callback"));
  assert(approvedRedirect("https://oauth-redirect.googleusercontent.com/r/example"));
  assert(!approvedRedirect("https://oauth-redirect.googleusercontent.com/unapproved"));
  assert(!approvedRedirect("https://chatgpt.com.evil.invalid/callback"));
  assert(!approvedRedirect("https://example.invalid@chatgpt.com/callback"));
  assert(approvedClientId("https://chatgpt.com/oauth/example/client.json"));
  assert(!approvedClientId("https://chatgpt.com/other/client.json"));
});

test("identity methods fail closed on partial configuration", () => {
  const configured = {
    GITHUB_CLIENT_ID: "client",
    GITHUB_CLIENT_SECRET: "secret",
    MCP_GITHUB_ALLOWED_USER_ID: "123",
    CLOUDFLARE_ACCESS_TEAM_DOMAIN: "https://team.cloudflareaccess.com",
    CLOUDFLARE_ACCESS_AUD: "aud",
    CLOUDFLARE_ACCESS_ALLOWED_EMAIL: "owner@example.com",
  } as Bindings;
  assert.deepEqual(identityMethods(configured), { github: true, cloudflare: true, passphrase: false });
  assert.throws(() => identityMethods({ ...configured, CLOUDFLARE_ACCESS_AUD: "" }));
  assert.throws(() => identityMethods({} as Bindings));
});

test("Wiki egress and public CDN egress have separate exact-origin policies", () => {
  const wiki = new Set(["https://wiki.example.com"]);
  const cdn = new Set(["https://media.example.com"]);
  withAllowedOrigins(wiki, cdn, () => {
    assert.equal(allowedOutbound("https://wiki.example.com/api.php", "POST"), "wiki");
    assert.equal(allowedOutbound("https://media.example.com/photo.webp", "GET"), "cdn");
    assert.throws(() => allowedOutbound("https://media.example.com/api.php", "POST"));
    assert.throws(() => allowedOutbound("https://wiki.example.com.evil.invalid/api.php", "GET"));
  });
  assert.throws(() => allowedOutbound("https://wiki.example.com/api.php", "GET"));
});
