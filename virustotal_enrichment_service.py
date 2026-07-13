import base64
import requests
from urllib.parse import quote

from config import Config


class VirusTotalEnrichmentService:
    """
    Deterministic service that enriches IOCs with VirusTotal's ``last_analysis_stats``.

    This is intentionally NOT an agentic/AI workflow: it performs plain HTTP GET
    requests to the appropriate VirusTotal v3 endpoint for each IOC type and
    extracts the four detection counters. Any failure (network error, HTTP error,
    IOC not found, or missing fields) results in empty values so that the export
    process never fails because a single IOC could not be enriched.
    """

    BASE_URL = "https://www.virustotal.com/api/v3"

    # The four ``last_analysis_stats`` fields appended to the Excel export.
    STAT_FIELDS = ("malicious", "suspicious", "undetected", "harmless")

    def __init__(self, timeout: int = 30):
        self.api_key = Config.VIRUSTOTAL_API_KEY
        self.timeout = timeout
        # Cache results per (endpoint, identifier) so repeated IOCs across pulses
        # are only queried once.
        self._cache = {}

    @staticmethod
    def _empty_stats() -> dict:
        """Return a stats dict with all four fields empty."""
        return {field: '' for field in VirusTotalEnrichmentService.STAT_FIELDS}

    def _resolve_endpoint(self, ioc_type: str, ioc_value: str):
        """
        Map an AlienVault OTX indicator type to the matching VirusTotal endpoint.

        Returns a (path, identifier) tuple, or None if the type is unsupported by
        VirusTotal (e.g. CVE, email) so it can be skipped without an API call.
        """
        if not ioc_value:
            return None

        ioc_type = (ioc_type or '').lower()

        # IP addresses
        if ioc_type in ('ipv4', 'ipv6'):
            return 'ip_addresses', ioc_value

        # Domains and hostnames
        if ioc_type in ('domain', 'hostname'):
            return 'domains', ioc_value

        # File hashes (MD5, SHA1, SHA256)
        if ioc_type.startswith('filehash'):
            return 'files', ioc_value

        # URLs / URIs: VirusTotal identifies a URL by the unpadded base64 of the URL.
        if ioc_type in ('url', 'uri'):
            url_id = base64.urlsafe_b64encode(ioc_value.encode()).decode().strip('=')
            return 'urls', url_id

        # Unsupported IOC type for VirusTotal (e.g. CVE, email, YARA, etc.)
        return None

    def get_stats(self, ioc_type: str, ioc_value: str) -> dict:
        """
        Fetch ``last_analysis_stats`` for a single IOC.

        Always returns a dict with the four STAT_FIELDS. Missing/unavailable
        values are represented as empty strings so the Excel cells stay blank.
        """
        endpoint = self._resolve_endpoint(ioc_type, ioc_value)
        if endpoint is None:
            return self._empty_stats()

        path, identifier = endpoint
        cache_key = (path, identifier)
        if cache_key in self._cache:
            return self._cache[cache_key]

        stats = self._empty_stats()
        try:
            url = f"{self.BASE_URL}/{path}/{quote(identifier, safe='')}"
            headers = {
                "accept": "application/json",
                "x-apikey": self.api_key,
            }
            response = requests.get(url, headers=headers, timeout=self.timeout)

            if response.status_code == 200:
                attributes = response.json().get('data', {}).get('attributes', {})
                last_analysis_stats = attributes.get('last_analysis_stats')
                if isinstance(last_analysis_stats, dict):
                    for field in self.STAT_FIELDS:
                        value = last_analysis_stats.get(field)
                        # Leave the cell empty when a field is absent.
                        if value is not None:
                            stats[field] = value
            # Any non-200 (404 not found, errors, rate limits) leaves stats empty.
        except requests.exceptions.RequestException:
            # Network/timeout errors must not break the export.
            pass
        except ValueError:
            # Response body was not valid JSON.
            pass

        self._cache[cache_key] = stats
        return stats
