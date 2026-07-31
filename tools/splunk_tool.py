"""
LangChain tool exposing the Splunk SIEM enrichment source to the agent.

This is an independent enrichment module: it does not touch the AlienVault or
VirusTotal tools. The agent calls it after the external threat-intelligence
lookups to verify whether an IOC has been observed in the organization's SIEM.
The tool never raises — a Splunk outage still yields a usable "SIEM Analysis"
section reporting the unavailability, so the chatbot keeps working.
"""
from langchain.tools import BaseTool

from splunk_service import SplunkSIEMService, format_siem_findings

# Shared service instance (client is created lazily on first real query).
_siem_service = SplunkSIEMService()


class SplunkSIEMTool(BaseTool):
    name: str = "splunk_siem_lookup"
    description: str = """
    Use this tool to check whether an IOC has been observed in the organization's
    internal SIEM logs (Splunk). Input should be a single IOC: an IP address,
    domain, URL, or file hash (MD5/SHA1/SHA256).
    Returns a "SIEM Analysis" section reporting whether the IOC was found, the
    number of matching events, first/last seen timestamps, affected hosts,
    related source/destination IPs, associated users, severity, and log sources.
    Always call this after the AlienVault and VirusTotal lookups so the final
    summary combines external threat intelligence with internal SIEM detections.
    """

    def _run(self, ioc: str) -> str:
        result = _siem_service.analyze(ioc)
        return format_siem_findings(result)

    async def _arun(self, ioc: str) -> str:
        return self._run(ioc)
