"""Read trusted deployment metadata using MODAL_TOKEN_ID/SECRET."""
import json
import modal
from modal.exception import NotFoundError

APP = "mediawiki-mcp-modal"

def read_release():
    try:
        url = modal.Function.from_name(APP, "mcp_web").get_web_url()
    except NotFoundError:
        return {"exists": False}
    try:
        info = modal.Function.from_name(APP, "release_info").remote()
    except NotFoundError:
        # Migration from a previous release that lacked the metadata function.
        return {"exists": True, "url": url}
    return {"exists": True, "url": url, **info}

if __name__ == "__main__":
    print(json.dumps(read_release()))
