# MediaWiki MCP on Modal

Deploy your own private ProfessionalWiki MediaWiki MCP for English and Chinese Sky Fandom. The upstream MCP runs via private stdio using your Fandom Bot Password. One MCP OAuth issuer offers GitHub and/or passphrase login according to your configured secrets.

## Setup

Fork this repository and enable Actions. Set Actions secrets MODAL_TOKEN_ID and MODAL_TOKEN_SECRET for your own Modal workspace. **No GitHub Actions variable or manually configured base URL is needed.** The authenticated Modal SDK looks up the deployed web URL. Create a [Fandom Bot Password](https://sky-children-of-the-light.fandom.com/wiki/Special:BotPasswords) with basic rights, edit and create pages as needed; avoid administrative or high-volume grants.

Create a Modal Secret named `mediawiki-mcp-auth` in your workspace:

| Key | Value |
| --- | --- |
| FANDOM_BOT_USERNAME | Full Fandom username@botname |
| FANDOM_BOT_PASSWORD | Generated Fandom Bot Password |

Add at least one complete authentication method:

- Passphrase: `MCP_AUTH_PASSPHRASE` (independent random string >=32 characters).
- GitHub: `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `MCP_GITHUB_ALLOWED_USER_ID` (one numeric ID, e.g. `gh api user --jq .id`).
- Optional: `MCP_OAUTH_SIGNING_KEY` (independent random string >=32 characters) overrides automatic OAuth state key derivation. Despite its historical name, it is an encryption key input, not a JWT signing key. If absent, GitHub mode derives an encryption key from the GitHub client secret and, when enabled, the passphrase using HKDF-SHA256; passphrase-only mode preserves its original derivation. Keep those credentials stable across deploys. Removing or rotating an existing explicit key may require reauthorization.

If both are configured, the login screen offers both. Partial GitHub configuration or no authentication method fails closed. Remove the old MCP_AUTH_MODE variable; it is ignored. No raw GitHub token or passphrase is accepted as an MCP bearer.

For GitHub, create a [GitHub OAuth App](https://github.com/settings/applications/new), not a GitHub App. Its homepage is your Modal web origin and its exact callback is `<origin>/auth/callback`. On a first deployment, the usual origin is `https://<workspace>--mediawiki-mcp-modal-mcp-web.us-east.modal.run`; verify it in the Modal dashboard after deployment and correct the GitHub app callback if necessary. No URL needs to be saved in GitHub Actions or Modal Secrets. The GitHub OAuth App requests only read:user. Each GitHub login and each subsequent GitHub-authenticated MCP request checks the immutable numeric user ID via GitHub /user.

Run the Deploy MediaWiki MCP workflow, then connect ChatGPT or Gemini (where custom apps are available) to the Modal web URL plus /mcp, select OAuth, and choose an enabled sign-in method. GitHub uses your own allowlisted account; passphrase is an alternate full-access authentication method. Keep both credentials private. Existing GitHub-mode sessions from the former separate OAuth proxy require reauthorization; passphrase-only state is retained when its key is unchanged. Adding/removing GitHub or rotating keys can require reconnecting.

## Connecting clients

Use the deployed Modal web URL plus /mcp in ChatGPT Plugins > Add custom MCP server (OAuth) or Gemini web > Settings > Connected Apps > Custom apps. Both use DCR and the same login choices. Gemini's official HTTPS redirect hosts and /r/ and /a/ paths are allowed; arbitrary callback hosts are not. Google currently limits personal custom apps by region and account eligibility. See [Gemini help](https://support.google.com/gemini/answer/17209137) and [ChatGPT help](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt).

## Update and rollback

GitHub Actions runs on main pushes, manual dispatch and daily 19:23 UTC. It reads release_info through the authenticated Modal SDK and compares upstream image digest and source revision, not public /healthz. Missing app means first deployment; a previous app without release_info is migrated. It verifies the upstream image's Cosign signature, extracts the compiled app and npm lockfile, and rebuilds the locked production dependencies on a Node/Python image. No upstream fork.

CI runs isolated identity and protocol tests. Modal candidate preflight validates the configured methods and runs OAuth plus both Wiki read-only checks without publishing. After deployment, the SDK checks the deployed release and retrieves the web URL; anonymous HTTP denial and OAuth metadata are checked against that URL. Failed live checks roll back or stop a first deployment. Manual dispatch accepts a signed digest to temporarily roll back; the next daily run tracks latest again.

The web function scales to zero with one maximum container, 0.5 CPU, 512 MiB RAM. Encrypted OAuth state is stored in a dedicated Modal Volume. GitHub credentials are encrypted at rest; upstream access is rechecked on every GitHub-authenticated request. GitHub sessions expire after 30 days and require login again. The OAuth implementation is single-owner and experimental, not an audited multi-tenant identity provider.

## Local deployment

Requires Docker, cosign, Python and Modal credentials.
```sh
python -m pip install -r requirements.txt
bash scripts/prepare-upstream.sh
export UPSTREAM_DIGEST="$(cat upstream/digest)"
export DEPLOY_REVISION="$(git rev-parse HEAD)"
modal run modal_app.py::preflight
modal deploy --strategy recreate modal_app.py
python scripts/check-live.py
```

The default wiki is sky-zh; select sky-en or sky-zh explicitly when needed. All enabled authentication methods grant access to the same Fandom Bot Password. Review edits, follow local Wiki policy, keep credentials least-privileged. No automatic Wiki edits are performed by CI.
