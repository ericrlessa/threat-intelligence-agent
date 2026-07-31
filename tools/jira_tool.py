"""
LangChain tool exposing single-IOC Jira issue creation to the chatbot.

Human-in-the-loop by design: creating a Jira issue is a side effect, so the tool
is gated by a ``confirmed`` flag.

  * ``confirmed=False`` (the default) NEVER touches Jira. It renders a draft
    preview of the issue that would be created and asks the user to confirm.
  * ``confirmed=True`` actually creates the issue — the agent is instructed
    (see the system prompt) to only set this after the user has explicitly
    confirmed in a follow-up message.

The Jira integration itself is reused from :class:`JiraService`, the same
service the Excel/button flow uses — this tool only adds the single-IOC,
confirmation-gated entry point. The tool never raises: configuration and API
errors are returned as readable text so the chatbot keeps working.
"""
from typing import Optional, Type

from langchain.tools import BaseTool
from pydantic import BaseModel, Field

from jira_service import JiraService


class CreateJiraIssueInput(BaseModel):
    """Arguments for the create_jira_issue tool."""

    ioc: str = Field(
        description="The single Indicator of Compromise the issue is about "
        "(an IP address, domain, URL, or file hash)."
    )
    report: str = Field(
        description="A concise threat-intelligence report/summary for the IOC, "
        "based on the findings from the current investigation (AlienVault, "
        "VirusTotal, SIEM). This becomes the issue description."
    )
    priority: Optional[str] = Field(
        default=None,
        description="Optional Jira priority name if the user asked for one, "
        "e.g. 'Highest', 'High', 'Medium', 'Low'.",
    )
    observation: Optional[str] = Field(
        default=None,
        description="Optional analyst note to include in the issue, only when "
        "the user asks for it (e.g. 'Contact John Analyst immediately').",
    )
    confirmed: bool = Field(
        default=False,
        description="Set to false to preview the draft issue for the user to "
        "confirm. Only set to true AFTER the user has explicitly confirmed they "
        "want the issue created in a follow-up message. Never set true on the "
        "first request.",
    )


def _render_draft(ioc: str, report: str, priority: Optional[str], observation: Optional[str]) -> str:
    """Render the confirmation preview shown before an issue is created."""
    lines = [
        "### Jira Issue Draft (not created yet)",
        f"- IOC: {ioc}",
        f"- Priority: {priority or 'Default (not specified)'}",
        "",
        "Report:",
        report.strip() or "(no report details provided)",
    ]
    if observation and observation.strip():
        lines.append("")
        lines.append(f"Observation: {observation.strip()}")
    lines.append("")
    lines.append(
        "⚠️ Please confirm: reply 'confirm' (or 'yes') to create this Jira "
        "issue, or tell me what to change."
    )
    return "\n".join(lines)


class CreateJiraIssueTool(BaseTool):
    name: str = "create_jira_issue"
    description: str = """
    Use this tool ONLY when the user explicitly asks to create a Jira issue,
    ticket, or incident for an IOC that was investigated in the conversation.
    It creates a single Jira issue about one IOC (IP, domain, URL, or file hash).

    Human-in-the-loop is mandatory:
      1. On the first request, call this tool with confirmed=false. It returns a
         draft preview of the issue WITHOUT creating anything. Show that draft to
         the user and ask them to confirm.
      2. Only after the user explicitly confirms (e.g. says "yes"/"confirm"),
         call this tool again with confirmed=true and the SAME details to
         actually create the issue.

    Provide a clear 'report' summarizing the investigation findings for the IOC.
    Include 'priority' only if the user requested one, and 'observation' only if
    the user asked to add a specific note.
    """
    args_schema: Type[BaseModel] = CreateJiraIssueInput

    def _run(
        self,
        ioc: str,
        report: str,
        priority: Optional[str] = None,
        observation: Optional[str] = None,
        confirmed: bool = False,
    ) -> str:
        ioc = (ioc or "").strip()
        if not ioc:
            return "No IOC was provided for the Jira issue. Please specify the IOC to raise the issue about."

        # Draft phase: never create, just show what would be created.
        if not confirmed:
            return _render_draft(ioc, report, priority, observation)

        # Confirmed phase: instantiate the service lazily so missing Jira config
        # only blocks this feature (mirrors the button endpoint behavior).
        try:
            jira_service = JiraService()
        except ValueError as e:
            return f"Cannot create the Jira issue — {str(e)}"

        result = jira_service.create_ioc_issue(
            ioc, report, priority=priority, observation=observation
        )

        if result.get("success"):
            key = result.get("key", "")
            url = result.get("url", "")
            link = f"[{key}]({url})" if url else key
            return (
                f"✅ Jira issue created for {ioc}: {link}\n"
                f"Include this link so the user can open the ticket."
            )

        return f"❌ Failed to create the Jira issue for {ioc}: {result.get('error', 'Unknown error')}"

    async def _arun(
        self,
        ioc: str,
        report: str,
        priority: Optional[str] = None,
        observation: Optional[str] = None,
        confirmed: bool = False,
    ) -> str:
        return self._run(ioc, report, priority=priority, observation=observation, confirmed=confirmed)
