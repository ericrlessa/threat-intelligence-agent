import requests
from typing import Optional
from langchain.tools import BaseTool
from config import Config
from ioc_links import format_ioc_links_markdown
from virustotal_enrichment_service import ALERT_MARKER


class VirusTotalIPTool(BaseTool):
    name: str = "virustotal_ip_lookup"
    description: str = """
    Use this tool to check the reputation and maliciousness of an IP address using VirusTotal.
    Input should be a valid IP address (e.g., '8.8.8.8').
    Returns detailed security information about the IP including malicious detections, network information, and reputation scores.
    """

    def _run(self, ip_address: str) -> str:
        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip_address}"
            headers = {
                "x-apikey": Config.VIRUSTOTAL_API_KEY
            }

            response = requests.get(url, headers=headers)

            if response.status_code == 200:
                data = response.json()
                attributes = data.get('data', {}).get('attributes', {})

                last_analysis_stats = attributes.get('last_analysis_stats', {})
                reputation = attributes.get('reputation', 0)
                country = attributes.get('country', 'Unknown')
                as_owner = attributes.get('as_owner', 'Unknown')

                result = f"""### VirusTotal Findings
VirusTotal Report for IP: {ip_address}

Community Score: {reputation}
Reputation Score: {reputation}
Country: {country}
AS Owner: {as_owner}

Detection Statistics:
- Malicious: {last_analysis_stats.get('malicious', 0)}
- Suspicious: {last_analysis_stats.get('suspicious', 0)}
- Harmless: {last_analysis_stats.get('harmless', 0)}
- Undetected: {last_analysis_stats.get('undetected', 0)}

Analysis: {'This IP has been flagged as malicious by security vendors.' if last_analysis_stats.get('malicious', 0) > 0 else 'No malicious activity detected by security vendors.'}
"""
                # Flag as malicious/suspicious when the Community Score is below 0.
                if isinstance(reputation, (int, float)) and reputation < 0:
                    result += (
                        f"{ALERT_MARKER} ⚠️ Malicious/Suspicious: VirusTotal "
                        f"Community Score is {reputation} (below 0).\n"
                    )
                result += format_ioc_links_markdown('ip', ip_address)
                return result
            elif response.status_code == 404:
                return f"IP address {ip_address} not found in VirusTotal database."
            else:
                return f"Error querying VirusTotal: {response.status_code} - {response.text}"

        except Exception as e:
            return f"Error checking IP with VirusTotal: {str(e)}"

    async def _arun(self, ip_address: str) -> str:
        return self._run(ip_address)
