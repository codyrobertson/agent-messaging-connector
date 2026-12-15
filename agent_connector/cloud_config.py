"""Validate a single Railway deployment before opening any socket to clients."""

import re
from urllib.parse import urlsplit

from . import cimd
from .core import Denied, require
from .host import CHATGPT_CLIENT, CHATGPT_RECEIVER


_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_RESERVED = {"localhost", "local", "internal", "invalid", "test", "example", "onion", "arpa"}


def _public_domain(value):
    # Syntax only. Provisioning, DNS ownership and live TLS are separate checks.
    require(isinstance(value, str) and value.isascii() and len(value) <= 253,
            "invalid_public_domain")
    labels = value.lower().split(".")
    require(
        len(labels) >= 2
        and all(_LABEL.fullmatch(label) for label in labels)
        and re.fullmatch(r"[a-z]{2,63}|xn--[a-z0-9-]+", labels[-1])
        and labels[-1] not in _RESERVED,
        "invalid_public_domain",
    )
    return ".".join(labels)


def load(env):
    """Return HTTPS origin, exact OAuth redirect, receiver allowlist and listen port."""
    domain = _public_domain(env.get("RAILWAY_PUBLIC_DOMAIN"))
    require(env.get("RAILWAY_VOLUME_MOUNT_PATH") == "/data", "volume_required_at_data")
    port = env.get("PORT")
    require(isinstance(port, str) and re.fullmatch(r"[0-9]{1,5}", port)
            and 1 <= int(port) <= 65535, "invalid_port")
    mode = env.get("CLANKER_EVENTS", "off")
    require(mode in ("on", "off"), "events_must_be_on_or_off")
    redirect = env.get("CLANKER_REDIRECT")
    require(
        isinstance(redirect, str) and redirect.startswith("https://")
        and redirect.isascii() and redirect.isprintable()
        and not any(ch in redirect for ch in " #\\"),
        "invalid_redirect",
    )
    try:
        parsed = urlsplit(redirect)
        require(parsed.hostname and parsed.username is None and parsed.password is None
                and parsed.port in (None, 443), "invalid_redirect")
    except ValueError:
        raise Denied("invalid_redirect") from None
    # Fetch only the pinned platform document, never a URL from the environment.
    cimd.verify(CHATGPT_CLIENT, [redirect], startup=True)
    events = [CHATGPT_RECEIVER] if mode == "on" else []
    return "https://" + domain, redirect, events, int(port)
