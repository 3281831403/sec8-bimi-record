"""BIMI record parsing and eligibility evaluation.

A BIMI record is a semicolon separated tag list whose first tag is ``v=BIMI1``.
The ``l`` tag names one https ``.pem`` URL without query or fragment and may be
empty, which means the domain declines to publish a logo.  The ``a`` tag names
the authority evidence URL.  A record only enables BIMI when DMARC is at full
enforcement (``p`` of quarantine or reject with ``pct=100``).
"""

from __future__ import annotations

import string
from urllib.parse import urlparse

VERSION = "BIMI1"
DEFAULT_SELECTOR = "default"
ENFORCING = ("quarantine", "reject")
_LABEL = set(string.ascii_lowercase + string.digits + "-")
_ERROR = "invalid bimi record"


def validate_selector(name):
    """Return a normalised selector: one lower case DNS label."""
    if not isinstance(name, str):
        raise ValueError(_ERROR)
    value = name.strip().lower()
    if not value:
        return DEFAULT_SELECTOR
    if len(value) > 63 or not set(value) <= _LABEL:
        raise ValueError(_ERROR)
    if value[0] == "-" or value[-1] == "-":
        raise ValueError(_ERROR)
    return value


def validate_location(value):
    """Return a normalised location; the empty string means declined."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip()
    if text == "":
        return ""
    parsed = urlparse(text)
    if parsed.scheme.lower() != "https":
        raise ValueError(_ERROR)
    if parsed.query or parsed.fragment:
        raise ValueError(_ERROR)
    if not parsed.path.lower().endswith(".pem"):
        raise ValueError(_ERROR)
    host = parsed.hostname or ""
    labels = host.split(".")
    if len(labels) < 2 or any(not label for label in labels):
        raise ValueError(_ERROR)
    if any(not set(label) <= _LABEL for label in labels):
        raise ValueError(_ERROR)
    return "https://" + host.lower() + parsed.path


def parse_record(text):
    """Parse one BIMI record; the version tag must come first."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    tags = {}
    order = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key:
            raise ValueError(_ERROR)
        if key in tags:
            raise ValueError(_ERROR)
        order.append(key)
        tags[key] = value
    if not order or order[0] != "v":
        raise ValueError(_ERROR)
    if tags.get("v", "").upper() != VERSION:
        raise ValueError(_ERROR)
    return {
        "v": VERSION,
        "l": validate_location(tags.get("l", "")),
        "a": validate_location(tags.get("a", "")),
    }


def select_record(records, selector=DEFAULT_SELECTOR):
    """Return the single record published under one selector."""
    wanted = validate_selector(str(selector))
    matches = [
        text
        for name, text in records
        if validate_selector(str(name)) == wanted
    ]
    if not matches:
        raise ValueError(_ERROR)
    if len(matches) > 1:
        raise ValueError(_ERROR)
    return parse_record(matches[0])


def dmarc_gate(dmarc):
    """Return True only at full DMARC enforcement."""
    policy = str(dmarc.get("p", "")).lower()
    if policy not in ENFORCING:
        return False
    pct = dmarc.get("pct", 100)
    try:
        pct_value = int(pct)
    except (TypeError, ValueError):
        return False
    if pct_value != 100:
        return False
    return True


def evaluate(records, dmarc, selector=DEFAULT_SELECTOR, policy=None):
    """Run parse, gate, location and authority before settling."""
    settings = dict(policy or {})
    result = {
        "status": "rejected",
        "stage": "parse",
        "reason": "malformed",
        "location": None,
        "authority": None,
    }
    try:
        record = select_record(records, selector)
    except (ValueError, TypeError, KeyError):
        return result
    result["stage"] = "gate"
    result["reason"] = "dmarc"
    if not dmarc_gate(dict(dmarc)):
        return result
    result["stage"] = "location"
    result["reason"] = "declined"
    if not record["l"]:
        result["status"] = "declined"
        return result
    result["stage"] = "authority"
    result["reason"] = "no_authority"
    if settings.get("require_authority", True) and not record["a"]:
        return result
    result["status"] = "enabled"
    result["stage"] = "settle"
    result["reason"] = ""
    result["location"] = record["l"]
    result["authority"] = record["a"] or None
    return result
