"""Dedicated OAuth storage and explicit, portable public origin."""
import os
from urllib.parse import urlsplit
import modal

def public_origin(value):
    p = urlsplit(value)
    if p.scheme != "https" or not p.hostname or p.username or p.password or p.path not in ("", "/") or p.query or p.fragment or p.port not in (None, 443):
        raise ValueError("MCP_BASE_URL must be the HTTPS deployment origin, without /mcp")
    return value.rstrip("/")

# No hard-coded workspace, account, or server hostname.
BASE_URL = public_origin(os.environ["MCP_BASE_URL"])
AUTH_VOLUME = modal.Volume.from_name("mediawiki-mcp-modal-oauth-state", create_if_missing=True)

class CommitOnWriteStore:
    """Commit durable OAuth storage before returning each mutation."""
    def __init__(self, store):
        self.store = store
    async def get(self, key, collection=None):
        return await self.store.get(key, collection=collection)
    async def get_many(self, keys, collection=None):
        return await self.store.get_many(keys, collection=collection)
    async def ttl(self, key, collection=None):
        return await self.store.ttl(key, collection=collection)
    async def ttl_many(self, keys, collection=None):
        return await self.store.ttl_many(keys, collection=collection)
    async def put(self, key, value, collection=None, ttl=None):
        await self.store.put(key, value, collection=collection, ttl=ttl)
        await AUTH_VOLUME.commit.aio()
    async def put_many(self, keys, values, collection=None, ttl=None):
        await self.store.put_many(keys, values, collection=collection, ttl=ttl)
        await AUTH_VOLUME.commit.aio()
    async def delete(self, key, collection=None):
        result = await self.store.delete(key, collection=collection)
        await AUTH_VOLUME.commit.aio()
        return result
    async def delete_many(self, keys, collection=None):
        result = await self.store.delete_many(keys, collection=collection)
        await AUTH_VOLUME.commit.aio()
        return result
