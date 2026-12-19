# MediaWiki MCP on Cloudflare Workers

A private Streamable HTTP MCP endpoint backed by ProfessionalWiki's MediaWiki MCP server. It runs on Workers Free, with Workers KV for OAuth records and a SQLite Durable Object for short-lived browser login attempts. The Worker calls the pinned upstream `createServer()` factory in process. The endpoint uses the configured MediaWiki Bot Password and grants access only to the configured owner.

## Set up the Worker

1. Clone the repository with `git clone --recurse-submodules`, or run `git submodule update --init --recursive` in an existing checkout. Use Node.js 24 and run `npm ci`.
2. Run `npx wrangler login`, then `npx wrangler kv namespace create OAUTH_KV`. Set the returned namespace ID in `CLOUDFLARE_OAUTH_KV_ID` and run `npm run deploy`.
3. Set the Worker variables and secrets in Cloudflare **Workers & Pages → Settings → Variables and Secrets**. For CLI secret updates, use `wrangler secret put <NAME>` after creating the Worker. Deployments preserve dashboard variables and secrets.
4. Enable at least one login method below. Connect ChatGPT or Gemini to `<MCP_PUBLIC_ORIGIN>/mcp` using OAuth.

| Binding | Value |
|---|---|
| `MCP_PUBLIC_ORIGIN` | Exact HTTPS Worker origin, without a trailing slash or `/mcp`. |
| `WIKI_CONFIG_JSON` | Cloudflare variable or secret containing the wiki entries and default key. |
| `MCP_ICON_PNG_BASE64` | Optional custom PNG, encoded as raw base64 (up to 5,000 characters). It replaces the default image on the login page and in MCP icon metadata. |
| `WIKI_CDN_ORIGINS` | Optional JSON array of exact HTTPS origins allowed for public file downloads. CDN calls receive no Wiki credentials. |
| `FANDOM_BOT_USERNAME` | Secret. Full Bot Password username including `@botname`. |
| `FANDOM_BOT_PASSWORD` | Secret. Bot Password with only the Wiki rights needed. |

Example value for `WIKI_CONFIG_JSON`. Use your own keys, names, hosts, and language paths. For a Wiki whose API is at `/api.php`, use an empty `scriptpath`. For an API at `/zh/api.php`, use `/zh`. Multiple configured wikis share the Bot Password, so include only sites that should receive those credentials. `readOnly` defaults to false, `attributeEdits` defaults to true, and `bot` defaults to false. Wiki management is disabled.

```json
{
  "defaultWiki": "primary",
  "wikis": {
    "primary": {
      "sitename": "Primary Wiki",
      "server": "https://wiki.example.com",
      "articlepath": "/wiki",
      "scriptpath": "",
      "readOnly": false
    }
  }
}
```

## Sign-in choices

The consent page shows the methods that are configured. GitHub and Cloudflare Access can be enabled together. Both sign in to the Worker, which then issues its own OAuth token for ChatGPT or Gemini.

**GitHub.** Create a GitHub OAuth App and set its callback to `<MCP_PUBLIC_ORIGIN>/auth/github`. Configure `GITHUB_CLIENT_ID`, secret `GITHUB_CLIENT_SECRET`, and `MCP_GITHUB_ALLOWED_USER_ID` as the owner's numeric GitHub ID. GitHub identity is checked at login and on each authenticated MCP request.

**Cloudflare Access.** Set up a Worker custom domain and create a self-hosted Access application protecting exactly `<worker-host>/auth/cloudflare`. Keep the rest of the hostname available to the Worker, including `/mcp`, `/authorize`, `/token`, and `/.well-known/*`. In Access, allow the owner's email and enable One-Time PIN or an identity provider. Configure `CLOUDFLARE_ACCESS_TEAM_DOMAIN` (for example, `https://team.cloudflareaccess.com`), `CLOUDFLARE_ACCESS_AUD` (the application's audience tag), and `CLOUDFLARE_ACCESS_ALLOWED_EMAIL` (the owner's email). The Worker validates the Access assertion's signature, issuer, audience, expiration, and email. MCP sessions established this way require new sign-in after the Access assertion expires.

**Passphrase.** Optionally set the secret `MCP_AUTH_PASSPHRASE` to an independent random string of at least 32 characters. The browser checks it before authorizing the MCP client. Changing it invalidates existing passphrase access.

A new origin requires a fresh MCP authorization. When testing the remote client for the first time, verify GitHub and Access separately, run `whoami` on each configured Wiki, and use a designated test page if verifying a real edit.

## Compatibility and release checks

- `npm run check` checks TypeScript and validates the upstream adaptation against the pinned checkout.
- `npm test` checks configuration and request policies.
- `npm run test:worker` bundles and runs the Worker in workerd against mocked Wiki and identity providers. It exercises discovery, DCR, PKCE, login, token refresh, and Wiki sessions.
- Upstream upgrades go through a PR. Check out an upstream release in the submodule, include the updated gitlink and any compatibility changes, and rerun the checks before deploying. `scripts/prepare-upstream.mjs` makes a disposable Worker-specific source copy and fails if the expected upstream code changes.
- Local-path uploads and unconfigured outbound origins are blocked. Worker-side URL uploads are capped at 8 MiB and do not fall back to Wiki-side copy-upload. Core Wiki reads and writes use the upstream tools. Test additional tools against the configured Wiki or CDN before depending on them.
- Test real client compatibility, cold requests, and CPU usage in Cloudflare before routing regular traffic to the Worker. Workers Free allows 10 ms of CPU per HTTP request.

## Default icon

The sign-in page, MCP server metadata, and tools without upstream icons use the [Wikimedia Community Logo](https://commons.wikimedia.org/wiki/File:Wikimedia_Community_Logo.svg) by WarX, released to the public domain. The image is served as a same-origin PNG. Set `MCP_ICON_PNG_BASE64` to override it with your own PNG (maximum 1,024 × 1,024 pixels). If the binding is empty or its PNG header is invalid, the Worker uses the bundled logo. MCP clients decide how to display the advertised icon and may prefer a client-side customization.

This is an independent connector. The MediaWiki project and Wikimedia Foundation do not sponsor this deployment.

The upstream update workflow checks for stable releases weekly and proposes a PR after running the Worker checks. Failed compatibility checks produce a draft. Enable GitHub Actions to create pull requests in the repository settings to use this workflow. It does not deploy or merge an upgrade.
