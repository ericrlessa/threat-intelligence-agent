"""
Utility for building external reference links for IOCs.

Centralizes the AlienVault OTX and VirusTotal URL templates so link generation
lives in exactly one place and can be reused wherever IOC links are displayed.
Only IOC types with a known URL template produce a link; unsupported types
(e.g. CVE) yield no link so that no empty or invalid links are ever shown.
"""
import base64
from urllib.parse import quote


def _alienvault_indicator_url(kind: str, value: str) -> str:
    """Build an AlienVault OTX indicator URL for the given kind/value."""
    return f"https://otx.alienvault.com/indicator/{kind}/{quote(value, safe='')}"


def _virustotal_ip_url(ip_address: str) -> str:
    """Build a VirusTotal GUI URL for an IP address."""
    return f"https://www.virustotal.com/gui/ip-address/{quote(ip_address, safe='')}"


def virustotal_gui_url(ioc_type: str, ioc_value: str) -> str:
    """
    Build a VirusTotal GUI URL for a supported IOC, or '' if unsupported.

    Values are URL-encoded so special characters are handled safely. URLs are
    identified by their unpadded base64url id, the same scheme VirusTotal uses.
    """
    if not ioc_value:
        return ""

    ioc_type = (ioc_type or '').strip().lower()

    if ioc_type in ('ip', 'ipv4', 'ipv6', 'ip_address'):
        return _virustotal_ip_url(ioc_value)

    if ioc_type in ('domain', 'hostname'):
        return f"https://www.virustotal.com/gui/domain/{quote(ioc_value, safe='')}"

    if ioc_type in ('file', 'filehash', 'hash', 'md5', 'sha1', 'sha256') or ioc_type.startswith('filehash'):
        return f"https://www.virustotal.com/gui/file/{quote(ioc_value, safe='')}"

    if ioc_type in ('url', 'uri'):
        url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().strip('=')
        return f"https://www.virustotal.com/gui/url/{url_id}"

    return ""


def build_ioc_links(ioc_type: str, ioc_value: str) -> list:
    """
    Return a list of ``(label, url)`` tuples for the given IOC.

    IOC values are URL-encoded so special characters are handled safely. Only
    IOC types with a corresponding URL template return links; anything else
    (e.g. CVE) returns an empty list.

    Args:
        ioc_type: The IOC type (e.g. 'domain', 'url', 'file', 'hostname', 'ip').
        ioc_value: The raw IOC value extracted from the user's message.

    Returns:
        List of (descriptive_label, url) tuples. Empty when no template applies.
    """
    if not ioc_value:
        return []

    ioc_type = (ioc_type or '').strip().lower()

    # File hashes (MD5, SHA1, SHA256) -> AlienVault OTX file indicator.
    if ioc_type in ('file', 'filehash', 'hash', 'md5', 'sha1', 'sha256'):
        return [("View in AlienVault OTX", _alienvault_indicator_url("file", ioc_value))]

    # Domains -> AlienVault OTX domain indicator.
    if ioc_type == 'domain':
        return [("View in AlienVault OTX", _alienvault_indicator_url("domain", ioc_value))]

    # Hostnames -> AlienVault OTX hostname indicator.
    if ioc_type == 'hostname':
        return [("View in AlienVault OTX", _alienvault_indicator_url("hostname", ioc_value))]

    # URLs -> AlienVault OTX url indicator.
    if ioc_type in ('url', 'uri'):
        return [("View in AlienVault OTX", _alienvault_indicator_url("url", ioc_value))]

    # IP addresses -> VirusTotal.
    if ioc_type in ('ip', 'ipv4', 'ipv6', 'ip_address'):
        return [("View in VirusTotal", _virustotal_ip_url(ioc_value))]

    # Unsupported IOC type (e.g. CVE) -> no link.
    return []


def format_ioc_links_markdown(ioc_type: str, ioc_value: str) -> str:
    """
    Render the reference links for an IOC as a markdown block.

    Returns an empty string when the IOC type has no link template, so callers
    can append the result unconditionally without producing empty sections.
    """
    links = build_ioc_links(ioc_type, ioc_value)
    if not links:
        return ""

    lines = "\n".join(f"- [{label}]({url})" for label, url in links)
    return f"\nReference Links:\n{lines}\n"
