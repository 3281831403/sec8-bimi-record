"""Public interface for the sec8-bimi-record exercise."""

from .record import (
    DEFAULT_SELECTOR,
    ENFORCING,
    VERSION,
    dmarc_gate,
    evaluate,
    parse_record,
    select_record,
    validate_location,
    validate_selector,
)

__all__ = [
    "VERSION",
    "DEFAULT_SELECTOR",
    "ENFORCING",
    "validate_selector",
    "validate_location",
    "parse_record",
    "select_record",
    "dmarc_gate",
    "evaluate",
]