import requests
from urllib.parse import quote
from langchain.tools import BaseTool
from config import Config
from ioc_links import format_ioc_links_markdown
from virustotal_enrichment_service import (
    VirusTotalEnrichmentService,
    format_virustotal_findings,
)

# Shared enrichment service so repeated IOC lookups reuse the response cache.
_vt_enrichment = VirusTotalEnrichmentService()


def _virustotal_section(ioc_type: str, ioc_value: str) -> str:
    """Return the 'VirusTotal Findings' markdown section for an IOC (or '')."""
    summary = _vt_enrichment.get_summary(ioc_type, ioc_value)
    return format_virustotal_findings(summary, ioc_type, ioc_value)


class AlienVaultHostnameTool(BaseTool):
    name: str = "alienvault_hostname_lookup"
    description: str = """
    Use this tool to look up threat intelligence information about a hostname using AlienVault OTX.
    Input should be a hostname (e.g., 'example.com').
    Returns threat intelligence data including pulse information and related IOCs.
    """

    def _run(self, hostname: str) -> str:
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/hostname/{hostname}/general"
            headers = {
                "X-OTX-API-KEY": Config.ALIENVAULT_API_KEY,
                "Accept": "application/json"
            }

            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                pulse_count = data.get('pulse_info', {}).get('count', 0)

                result = f"""### AlienVault Findings
AlienVault OTX Report for Hostname: {hostname}

Pulse Count: {pulse_count}
Related Pulses: {pulse_count} threat intelligence pulse(s) reference this hostname

Analysis: {'This hostname appears in threat intelligence reports and may be associated with malicious activity.' if pulse_count > 0 else 'No threat intelligence pulses found for this hostname.'}
"""
                result += format_ioc_links_markdown('hostname', hostname)
                result += _virustotal_section('hostname', hostname)
                return result
            else:
                return f"Error querying AlienVault OTX: {response.status_code} - {response.text}"

        except Exception as e:
            return f"Error checking hostname with AlienVault: {str(e)}"

    async def _arun(self, hostname: str) -> str:
        return self._run(hostname)


class AlienVaultDomainTool(BaseTool):
    name: str = "alienvault_domain_lookup"
    description: str = """
    Use this tool to look up threat intelligence information about a domain using AlienVault OTX.
    Input should be a domain name (e.g., 'google.com').
    Returns threat intelligence data including pulse information and related IOCs.
    """

    def _run(self, domain: str) -> str:
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/general"
            headers = {
                "X-OTX-API-KEY": Config.ALIENVAULT_API_KEY,
                "Accept": "application/json"
            }

            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                pulse_count = data.get('pulse_info', {}).get('count', 0)

                result = f"""### AlienVault Findings
AlienVault OTX Report for Domain: {domain}

Pulse Count: {pulse_count}
Related Pulses: {pulse_count} threat intelligence pulse(s) reference this domain

Analysis: {'This domain appears in threat intelligence reports and may be associated with malicious activity.' if pulse_count > 0 else 'No threat intelligence pulses found for this domain.'}
"""
                result += format_ioc_links_markdown('domain', domain)
                result += _virustotal_section('domain', domain)
                return result
            else:
                return f"Error querying AlienVault OTX: {response.status_code} - {response.text}"

        except Exception as e:
            return f"Error checking domain with AlienVault: {str(e)}"

    async def _arun(self, domain: str) -> str:
        return self._run(domain)


class AlienVaultURLTool(BaseTool):
    name: str = "alienvault_url_lookup"
    description: str = """
    Use this tool to check the reputation of a URL using AlienVault OTX.
    Input should be a full URL (e.g., 'https://example.com/path').
    Returns threat intelligence data about the URL.
    """

    def _run(self, url_to_check: str) -> str:
        try:
            encoded_url = quote(url_to_check, safe='')
            url = f"https://otx.alienvault.com/api/v1/indicators/url/{encoded_url}/general"
            headers = {
                "X-OTX-API-KEY": Config.ALIENVAULT_API_KEY,
                "Accept": "application/json"
            }

            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                pulse_count = data.get('pulse_info', {}).get('count', 0)

                result = f"""### AlienVault Findings
AlienVault OTX Report for URL: {url_to_check}

Pulse Count: {pulse_count}
Related Pulses: {pulse_count} threat intelligence pulse(s) reference this URL

Analysis: {'This URL appears in threat intelligence reports and may be malicious.' if pulse_count > 0 else 'No threat intelligence pulses found for this URL.'}
"""
                result += format_ioc_links_markdown('url', url_to_check)
                result += _virustotal_section('url', url_to_check)
                return result
            else:
                return f"Error querying AlienVault OTX: {response.status_code} - {response.text}"

        except Exception as e:
            return f"Error checking URL with AlienVault: {str(e)}"

    async def _arun(self, url_to_check: str) -> str:
        return self._run(url_to_check)


class AlienVaultFileHashTool(BaseTool):
    name: str = "alienvault_file_hash_lookup"
    description: str = """
    Use this tool to look up threat intelligence about a file hash using AlienVault OTX.
    Input should be a file hash in MD5, SHA1, or SHA256 format.
    Returns threat intelligence data about the file including malware associations.
    """

    def _run(self, file_hash: str) -> str:
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/file/{file_hash}/general"
            headers = {
                "X-OTX-API-KEY": Config.ALIENVAULT_API_KEY,
                "Accept": "application/json"
            }

            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                pulse_count = data.get('pulse_info', {}).get('count', 0)

                result = f"""### AlienVault Findings
AlienVault OTX Report for File Hash: {file_hash}

Pulse Count: {pulse_count}
Related Pulses: {pulse_count} threat intelligence pulse(s) reference this file hash

Analysis: {'This file hash appears in threat intelligence reports and may be associated with malware.' if pulse_count > 0 else 'No threat intelligence pulses found for this file hash.'}
"""
                result += format_ioc_links_markdown('file', file_hash)
                result += _virustotal_section('filehash', file_hash)
                return result
            else:
                return f"Error querying AlienVault OTX: {response.status_code} - {response.text}"

        except Exception as e:
            return f"Error checking file hash with AlienVault: {str(e)}"

    async def _arun(self, file_hash: str) -> str:
        return self._run(file_hash)


class AlienVaultCVETool(BaseTool):
    name: str = "alienvault_cve_lookup"
    description: str = """
    Use this tool to look up information about a CVE (Common Vulnerabilities and Exposures) using AlienVault OTX.
    Input should be a CVE identifier (e.g., 'CVE-2021-44228').
    Returns threat intelligence data about the vulnerability.
    """

    def _run(self, cve: str) -> str:
        try:
            url = f"https://otx.alienvault.com/api/v1/indicators/cve/{cve}/general"
            headers = {
                "X-OTX-API-KEY": Config.ALIENVAULT_API_KEY,
                "Accept": "application/json"
            }

            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                pulse_count = data.get('pulse_info', {}).get('count', 0)
                description = data.get('description', 'No description available')

                result = f"""### AlienVault Findings
AlienVault OTX Report for CVE: {cve}

Description: {description}
Pulse Count: {pulse_count}
Related Pulses: {pulse_count} threat intelligence pulse(s) reference this CVE

Analysis: {'This CVE is actively discussed in threat intelligence communities.' if pulse_count > 0 else 'Limited threat intelligence available for this CVE.'}
"""
                return result
            else:
                return f"Error querying AlienVault OTX: {response.status_code} - {response.text}"

        except Exception as e:
            return f"Error checking CVE with AlienVault: {str(e)}"

    async def _arun(self, cve: str) -> str:
        return self._run(cve)
