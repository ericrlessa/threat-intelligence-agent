"""
Data models and exceptions for the Splunk SIEM enrichment source.

Kept separate from the client (transport) and service (orchestration) layers so
the shape of a SIEM result and the error taxonomy live in exactly one place and
can be imported without pulling in the ``requests`` dependency.
"""
from dataclasses import dataclass, field
from typing import List, Optional


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #
class SplunkError(Exception):
    """Base class for all Splunk integration errors."""


class SplunkUnavailableError(SplunkError):
    """Splunk could not be reached (connection refused, DNS, network error)."""


class SplunkAuthenticationError(SplunkError):
    """Splunk rejected the supplied credentials (HTTP 401/403)."""


class SplunkSearchTimeoutError(SplunkError):
    """A dispatched search did not finish within the allotted time."""


# --------------------------------------------------------------------------- #
# Result model
# --------------------------------------------------------------------------- #
@dataclass
class SIEMResult:
    """
    Structured outcome of a Splunk SIEM lookup for a single IOC.

    All list fields default to empty and scalar fields to None so callers can
    render a consistent "SIEM Analysis" section regardless of which fields a
    given Splunk environment actually populated.

    ``error`` is set (and ``found`` stays False) when the lookup could not be
    completed — for example Splunk being unavailable, an authentication failure
    or a search timeout. The chatbot uses this to report the SIEM step honestly
    while continuing with the external threat-intelligence findings.
    """

    ioc: str
    ioc_type: str
    found: bool = False
    event_count: int = 0
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    hosts: List[str] = field(default_factory=list)
    src_ips: List[str] = field(default_factory=list)
    dest_ips: List[str] = field(default_factory=list)
    users: List[str] = field(default_factory=list)
    severities: List[str] = field(default_factory=list)
    sources: List[str] = field(default_factory=list)
    sourcetypes: List[str] = field(default_factory=list)
    # A handful of representative raw events (dicts) shown when useful.
    sample_events: List[dict] = field(default_factory=list)
    # The SPL query that was executed, for transparency/debugging.
    spl_query: Optional[str] = None
    # Populated only when the lookup failed; None on success.
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        """True when the lookup completed without error (regardless of hits)."""
        return self.error is None
