"""Public smoke tests for BIMI record handling."""

from __future__ import annotations

import pytest

from bimirec import (
    dmarc_gate,
    evaluate,
    parse_record,
    select_record,
    validate_location,
    validate_selector,
)

BASE = {"p": "reject", "pct": 100}
DEFAULT_LOCATION = "https://signer.example/logo.pem"
AUTHORITY = "https://vmc.example/vmc.pem"


def record_text(l=DEFAULT_LOCATION, a=AUTHORITY):
    parts = ["v=BIMI1"]
    if l is not None:
        parts.append("l=" + l)
    if a is not None:
        parts.append("a=" + a)
    return "; ".join(parts)


def test_record_version_and_tags() -> None:
    record = parse_record("v=BIMI1; l=https://signer.example/logo.pem; a=")
    assert record["l"] == DEFAULT_LOCATION
    assert record["a"] == ""
    with pytest.raises(ValueError):
        parse_record("l=https://signer.example/logo.pem; v=BIMI1")
    with pytest.raises(ValueError):
        parse_record("v=BIMI2; l=")
    with pytest.raises(ValueError):
        parse_record("v=BIMI1; l=; l=https://signer.example/logo.pem")
    assert parse_record("V=bimi1; note=1")["l"] == ""


def test_location_must_be_https_pem() -> None:
    assert validate_location("") == ""
    assert validate_location("https://Signer.Example/Logo.PEM") == (
        "https://signer.example/Logo.PEM"
    )
    for bad in (
        "http://signer.example/logo.pem",
        "ftp://signer.example/logo.pem",
        "https://signer.example/logo.pem?x=1",
        "https://signer.example/logo.pem#frag",
        "https://signer.example/logo.svg",
        "https://localhost/logo.pem",
    ):
        with pytest.raises(ValueError):
            validate_location(bad)


def test_selector_and_record_selection() -> None:
    assert validate_selector("") == "default"
    assert validate_selector(" Brand ") == "brand"
    for bad in ("-bad", "bad-", "x" * 64, "a.b"):
        with pytest.raises(ValueError):
            validate_selector(bad)
    records = [
        ("default", record_text()),
        ("brand", record_text(l="https://brand.example/logo.pem")),
    ]
    assert select_record(records)["l"] == DEFAULT_LOCATION
    assert select_record(records, "BRAND")["l"] == "https://brand.example/logo.pem"
    with pytest.raises(ValueError):
        select_record(records, "missing")
    with pytest.raises(ValueError):
        select_record([("default", record_text()), ("default", record_text())])


def test_dmarc_gate_needs_full_enforcement() -> None:
    assert dmarc_gate({"p": "reject", "pct": 100}) is True
    assert dmarc_gate({"p": "quarantine"}) is True
    assert dmarc_gate({"p": "none", "pct": 100}) is False
    assert dmarc_gate({"p": "reject", "pct": 50}) is False
    assert dmarc_gate({"p": "reject", "pct": 0}) is False


def test_evaluate_statuses() -> None:
    declined = evaluate([("default", "v=BIMI1; l=; a=")], BASE)
    assert declined == {
        "status": "declined",
        "stage": "location",
        "reason": "declined",
        "location": None,
        "authority": None,
    }
    enabled = evaluate([("default", record_text())], BASE)
    assert enabled == {
        "status": "enabled",
        "stage": "settle",
        "reason": "",
        "location": DEFAULT_LOCATION,
        "authority": AUTHORITY,
    }
    no_authority = evaluate([("default", record_text(a=""))], BASE)
    assert no_authority["status"] == "rejected"
    assert no_authority["reason"] == "no_authority"
    assert no_authority["location"] is None
    relaxed = evaluate([("default", record_text(a=""))], BASE, policy={"require_authority": False})
    assert relaxed["status"] == "enabled"
    assert relaxed["authority"] is None