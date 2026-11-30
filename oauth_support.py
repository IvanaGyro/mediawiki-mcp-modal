"""Dedicated OAuth storage; isolated from the sandbox MCP."""
import os
import modal

BASE_URL = os.getenv("MCP_BASE_URL", "https://ivanagyro--mediawiki-mcp-modal-mcp-web.us-east.modal.run").rstrip("/")
AUTH_VOLUME = modal.Volume.from_name("mediawiki-mcp-modal-oauth-state", create_if_missing=True)
