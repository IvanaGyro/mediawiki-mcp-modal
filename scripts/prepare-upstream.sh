#!/usr/bin/env bash
set -euo pipefail
image=ghcr.io/professionalwiki/mediawiki-mcp-server
digest="${1:-$(docker buildx imagetools inspect "$image:latest" | awk '/^Digest:/ {print $2; exit}')}"
[[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]]
cosign verify "$image@$digest" \
  --certificate-identity-regexp '^https://github.com/ProfessionalWiki/MediaWiki-MCP-Server/.github/workflows/publish-image.yml@.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com >/dev/null
docker pull --platform linux/amd64 "$image@$digest"
cid=$(docker create --platform linux/amd64 "$image@$digest")
trap 'docker rm -f "$cid" >/dev/null' EXIT
rm -rf upstream
mkdir upstream
for file in dist package.json package-lock.json server.json; do
  docker cp "$cid:/app/$file" "upstream/$file"
done
printf '%s\n' "$digest" > upstream/digest
