# MediaWiki MCP on Modal

Deploy your own private instance of [ProfessionalWiki MediaWiki MCP](https://github.com/ProfessionalWiki/MediaWiki-MCP-Server) for English and Chinese Sky Fandom. ChatGPT connects using OAuth (CIMD/DCR, PKCE). The upstream MCP communicates over private stdio and uses your Fandom Bot Password. No upstream fork, public backend port, or hard-coded GitHub owner.

## Setup

Fork this repository and enable Actions. Create your own [Fandom Bot Password](https://sky-children-of-the-light.fandom.com/wiki/Special:BotPasswords) with basic rights, edit existing pages and create pages as needed. Avoid administrative and high-volume grants.

Choose your Modal workspace's deployment origin, normally `https://<workspace>--mediawiki-mcp-modal-mcp-web.us-east.modal.run` (verify the actual URL in Modal). Set the repository Actions **variable** `MCP_BASE_URL` to that origin, without /mcp. It is not sensitive. In Actions **secrets**, set `MODAL_TOKEN_ID` and `MODAL_TOKEN_SECRET` for your own workspace.

Create a Modal Secret named `mediawiki-mcp-auth` in your own workspace's main environment:

| Key | Value |
| --- | --- |
| FANDOM_BOT_USERNAME | Full Fandom username@botname |
| FANDOM_BOT_PASSWORD | Generated Fandom bot password |
| MCP_AUTH_MODE | github (recommended) or passphrase |

### GitHub OAuth mode

1. Create your own [GitHub OAuth App](https://github.com/settings/developers) (not a GitHub App). Set its homepage to your Modal origin and its exact Authorization callback URL to `<MCP_BASE_URL>/auth/callback`. Do not enable wildcard callbacks.
2. Generate a client secret. Find your numeric GitHub user ID with `gh api user --jq .id` while logged into the intended account, or `https://api.github.com/users/YOUR_LOGIN` and read the id field.
3. Add these keys to the same Modal Secret:

| Key | Value |
| --- | --- |
| GITHUB_CLIENT_ID | OAuth App client ID |
| GITHUB_CLIENT_SECRET | OAuth App client secret |
| MCP_GITHUB_ALLOWED_USER_ID | Your positive numeric GitHub user ID (one ID only) |
| MCP_OAUTH_SIGNING_KEY | Independent random string of at least 32 characters, e.g. openssl rand -hex 32 |

The server uses the authenticated GitHub /user response, checks the numeric ID at token exchange, refresh and every protected MCP request, and rejects missing or mismatched identity. The GitHub login name is never an authorization rule. Only read:user is requested; no repository scope. GitHub tokens themselves are not accepted at /mcp. The OAuth state is encrypted and isolated from other owners and passphrase mode. Changing the owner ID or signing key requires a new login.

### Passphrase mode (optional)

Set MCP_AUTH_MODE=passphrase and MCP_AUTH_PASSPHRASE to an independent random string of at least 32 characters. This remains the default when MCP_AUTH_MODE is absent for backward compatibility. GitHub-specific credentials are not required in this mode.

### Deploy and connect

Run the repository's Deploy MediaWiki MCP workflow manually after configuring your secrets. Connect ChatGPT to `<MCP_BASE_URL>/mcp`, choose OAuth, and follow the authorization screens. In GitHub mode, use your allowlisted GitHub account; in passphrase mode enter the private passphrase only on the HTTPS consent screen. Both modes are intended for ChatGPT, not arbitrary OAuth client redirects.

Never share your Fandom credentials or OAuth signing key, and never put them in GitHub repository files or Actions logs. Only Modal deployment tokens belong in GitHub Actions Secrets.

## Update and rollback

GitHub Actions runs on main pushes, manually, and daily at 19:23 UTC. It compares the upstream stable image digest and repository SHA with the running release's /healthz. Unchanged releases are skipped. It verifies upstream's cosign release signature before extracting the compiled app and npm lockfile from the official image. A Debian Node 26 image rebuilds the locked production dependencies for Modal's Python runtime; no TypeScript build or upstream fork. The backend is stdio, so no HTTP static-credential fallback is necessary.

Before production deployment, CI tests the GitHub identity allowlist with simulated GitHub API responses and checks anonymous denial. An isolated Modal function validates the configured authentication mode and exercises the passphrase OAuth protocol and both wikis with real upstream tools. Live interactive GitHub OAuth requires an actual owner sign-in. It checks the Bot Password identity and edit right without writing any page. After deployment it checks the live digest, OAuth discovery and anonymous denial; failure rolls back to the previous deployment (or stops a failed first deployment). To redeploy a known signed release, use workflow_dispatch with its sha256 digest. The next daily run tracks latest again. To hold a rollback indefinitely, disable the scheduled workflow or change its release selection.

The production function uses one autoscaling container (0 minimum), 0.5 CPU, 512 MiB and a 60-second scaledown window. OAuth state is encrypted in a dedicated Modal Volume; deploys use recreate to avoid overlapping state writers. Keep the passphrase or GitHub signing key stable across deployments. GitHub mode uses a separate encrypted state directory; switching mode requires reconnecting ChatGPT. Passphrase rotation requires deliberately resetting its old encrypted state.

## Wiki settings and security

Default is sky-zh; select sky-en or sky-zh explicitly for tool calls. Both are editable, with attribution enabled and bot marking off. The gateway grants all authorized clients the same Fandom identity. Do not share it with other people. Keep the Bot Password least-privileged; review diffs before publishing and follow each Wiki's rules. Upload directories and Wiki-management tools are disabled. No automatic article edits are performed by deployment workflows.

The consent implementation is adapted from [modal-sandbox-mcp/passphrase_oauth.py](https://github.com/IvanaGyro/modal-sandbox-mcp/blob/main/passphrase_oauth.py) (blob e694cf33004eded465c89482c1b9fbc6b05dedb0); scope, subject, text, base URL and encrypted state are separate. It is a personal experimental OAuth provider, not a hardened multi-tenant identity service.

## Local deployment

Requires Docker, cosign, Python 3.12 and Modal credentials.
```sh
python -m pip install -r requirements.txt
bash scripts/prepare-upstream.sh
export MCP_BASE_URL="https://YOUR-MODAL-ORIGIN"
export UPSTREAM_DIGEST="$(cat upstream/digest)"
export DEPLOY_REVISION="$(git rev-parse HEAD)"
modal run modal_app.py::preflight
modal deploy --strategy recreate modal_app.py
```

Actual Fandom login, Modal deployment and ChatGPT UI authorization must be verified in your workspace; the CI workflow is the integration test. No Wiki write is needed for the smoke test.
