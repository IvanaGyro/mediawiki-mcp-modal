# MediaWiki MCP on Modal

Private single-owner deployment of [ProfessionalWiki MediaWiki MCP](https://github.com/ProfessionalWiki/MediaWiki-MCP-Server) for English and Chinese Sky Fandom. ChatGPT uses OAuth (CIMD/DCR, PKCE); the backend uses a Fandom Bot Password. No upstream fork and no public backend port.

## Setup

1. Create a [Fandom Bot Password](https://sky-children-of-the-light.fandom.com/wiki/Special:BotPasswords). Grant basic rights, edit existing pages and create pages as needed; avoid administrative and high-volume grants.
2. In the Modal **main** environment create a Secret named `mediawiki-mcp-auth` with:
   - `FANDOM_BOT_USERNAME`: full username@botname
   - `FANDOM_BOT_PASSWORD`: generated bot password
   - `MCP_AUTH_PASSPHRASE`: independent random string of at least 32 characters (e.g. `openssl rand -hex 32`).
3. In [GitHub Actions secrets](https://github.com/IvanaGyro/mediawiki-mcp-modal/settings/secrets/actions), add `MODAL_TOKEN_ID` and `MODAL_TOKEN_SECRET` for the target workspace. Never put Fandom credentials or the passphrase in GitHub.
4. Run [Deploy MediaWiki MCP](https://github.com/IvanaGyro/mediawiki-mcp-modal/actions/workflows/deploy.yml) manually after configuring secrets. Default endpoint (verify actual Modal deployment URL):
   `https://ivanagyro--mediawiki-mcp-modal-mcp-web.us-east.modal.run/mcp`.
   If the Modal hostname differs, set the repository Actions variable `MCP_BASE_URL` to the actual origin without /mcp and redeploy.
5. In ChatGPT add a custom MCP server, select OAuth, then enter the passphrase only on the server's HTTPS consent screen. The OAuth provider intentionally accepts ChatGPT callbacks only; Codex OAuth is not configured.

## Update and rollback

GitHub Actions runs on main pushes, manually, and daily at 19:23 UTC. It compares the upstream stable image digest and repository SHA with the running release's /healthz. Unchanged releases are skipped. It verifies upstream's cosign release signature before extracting the compiled app and npm lockfile from the official image. A Debian Node 26 image rebuilds the locked production dependencies for Modal's Python runtime; no TypeScript build or upstream fork. The backend is stdio, so no HTTP static-credential fallback is necessary.

Before production deployment, an isolated Modal function runs a real OAuth flow and reads both wikis using the authenticated upstream tools. It checks the Bot Password identity and edit right without writing any page. After deployment it checks the live digest, OAuth discovery and anonymous denial; failure rolls back to the previous deployment (or stops a failed first deployment). To redeploy a known signed release, use workflow_dispatch with its sha256 digest. The next daily run tracks latest again. To hold a rollback indefinitely, disable the scheduled workflow or change its release selection.

The production function uses one autoscaling container (0 minimum), 0.5 CPU, 512 MiB and a 60-second scaledown window. OAuth state is encrypted in a dedicated Modal Volume; deploys use recreate to avoid overlapping state writers. Keep the passphrase stable across deployments. Rotating it requires deliberately clearing/replacing the OAuth state volume and reconnecting ChatGPT.

## Wiki settings and security

Default is sky-zh; select sky-en or sky-zh explicitly for tool calls. Both are editable, with attribution enabled and bot marking off. The gateway grants all authorized clients the same Fandom identity. Do not share it with other people. Keep the Bot Password least-privileged; review diffs before publishing and follow each Wiki's rules. Upload directories and Wiki-management tools are disabled. No automatic article edits are performed by deployment workflows.

The consent implementation is adapted from [modal-sandbox-mcp/passphrase_oauth.py](https://github.com/IvanaGyro/modal-sandbox-mcp/blob/main/passphrase_oauth.py) (blob e694cf33004eded465c89482c1b9fbc6b05dedb0); scope, subject, text, base URL and encrypted state are separate. It is a personal experimental OAuth provider, not a hardened multi-tenant identity service.

## Local deployment

Requires Docker, cosign, Python 3.12 and Modal credentials.
```sh
python -m pip install -r requirements.txt
bash scripts/prepare-upstream.sh
export UPSTREAM_DIGEST="$(cat upstream/digest)"
export DEPLOY_REVISION="$(git rev-parse HEAD)"
modal run modal_app.py::preflight
modal deploy --strategy recreate modal_app.py
```

Actual Fandom login, Modal deployment and ChatGPT UI authorization must be verified in your workspace; the CI workflow is the integration test. No Wiki write is needed for the smoke test.
