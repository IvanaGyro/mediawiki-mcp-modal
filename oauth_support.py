"""Trusted public URL lookup through the authenticated Modal SDK."""
import os
from urllib.parse import urlsplit
import modal

APP_NAME = "mediawiki-mcp-modal"

def public_origin(value):
    p = urlsplit(value)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.path not in ("", "/") or p.query or p.fragment or p.port not in (None, 443):
        raise ValueError("Expected an HTTPS origin without /mcp")
    return value.rstrip("/")

def base_url():
    # Internal override for isolated tests only; production passes the URL
    # returned by the Modal control plane, never a client Host header.
    return public_origin(os.environ["MCP_BASE_URL"])

def deployed_url():
    return public_origin(modal.Function.from_name(APP_NAME, "mcp_web").get_web_url())

AUTH_VOLUME = modal.Volume.from_name("mediawiki-mcp-modal-oauth-state", create_if_missing=True)
