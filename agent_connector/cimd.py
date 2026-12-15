"""Public OAuth client metadata. Only operator-pinned URLs may be fetched."""

import json
import time
from urllib.parse import urlsplit

from .core import Denied, require
from .webhooks import connection


def validate_url(url):
    p = urlsplit(url)
    require(
        p.scheme == "https"
        and p.hostname
        and p.path not in ("", "/")
        and p.username is None
        and p.password is None
        and p.port in (None, 443)
        and not any(ch in url for ch in "#?\\")
        and url.isascii()
        and all(32 < ord(c) < 127 for c in url)
    )
    return p


def fetch(url):
    p = validate_url(url)
    conn = connection(p)
    try:
        conn.request("GET", p.path, headers={"Accept": "application/json"})
        r = conn.getresponse()
        require(r.status == 200 and r.headers.get_content_type() == "application/json")
        body = r.read(32769)
        require(len(body) <= 32768)
        return json.loads(body)
    finally:
        conn.close()


def startup_fetch(client):
    """Only retry transient network failures during boot, never a denied policy."""
    for delay in (1, 3):
        try:
            return fetch(client)
        except (TimeoutError, ConnectionError):
            time.sleep(delay)
    return fetch(client)


def verify(client, redirects, *, startup=False):
    try:
        doc = startup_fetch(client) if startup else fetch(client)
        require(doc["client_id"] == client)
        require(isinstance(doc["client_name"], str) and doc["client_name"].strip())
        listed = doc["redirect_uris"]
        require(isinstance(listed, list) and all(r in listed for r in redirects))
        methods = doc.get(
            "token_endpoint_auth_methods_supported",
            [doc.get("token_endpoint_auth_method")],
        )
        require(isinstance(methods, list) and "none" in methods)
        for field, required in [
            ("grant_types", "authorization_code"),
            ("response_types", "code"),
        ]:
            values = doc.get(field, [required])
            require(isinstance(values, list) and required in values)
    except Exception:
        raise Denied("invalid_client_metadata") from None
