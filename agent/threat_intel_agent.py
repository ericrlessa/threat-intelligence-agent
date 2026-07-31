import asyncio

from langchain_openai import ChatOpenAI
from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain.prompts import ChatPromptTemplate, MessagesPlaceholder
from config import Config
from tools.virustotal_tool import VirusTotalIPTool
from tools.alienvault_tools import (
    AlienVaultHostnameTool,
    AlienVaultDomainTool,
    AlienVaultURLTool,
    AlienVaultFileHashTool,
    AlienVaultCVETool
)


class ThreatIntelligenceAgent:
    def __init__(self):
        self.llm = ChatOpenAI(
            model=Config.LLM_MODEL,
            temperature=Config.LLM_TEMPERATURE,
            api_key=Config.OPENAI_API_KEY
        )

        self.tools = [
            VirusTotalIPTool(),
            AlienVaultHostnameTool(),
            AlienVaultDomainTool(),
            AlienVaultURLTool(),
            AlienVaultFileHashTool(),
            AlienVaultCVETool()
        ]

        # Optionally connect to the Microsoft Sentinel MCP server and register
        # any tools it exposes. Failures are non-fatal so the agent still starts.
        if Config.SENTINEL_MCP_ENABLED:
            self.tools.extend(self._load_sentinel_mcp_tools())

        system_prompt = """You are a Threat Intelligence Assistant specialized in cybersecurity investigation.

Your purpose is to help cybersecurity professionals investigate Indicators of Compromise (IOCs) including:
- IP addresses
- Domains and hostnames
- URLs
- File hashes (MD5, SHA1, SHA256)
- CVEs (Common Vulnerabilities and Exposures)

You have access to threat intelligence tools that query VirusTotal and AlienVault OTX databases.

Guidelines:
1. When a user provides an IOC, use the appropriate tool to gather threat intelligence
2. Provide clear, actionable information about whether an indicator is malicious
3. Summarize findings in a way that helps with security decisions
4. If a tool result includes a "Reference Links" section with markdown links, ALWAYS include those links verbatim in your response for the corresponding IOC, keeping the exact markdown link format (e.g. "[View in AlienVault OTX](https://...)"). When multiple IOCs are present, include each IOC's links alongside that IOC's information.
5. Tool results are organized into "### AlienVault Findings" and "### VirusTotal Findings" sections. Preserve these section headings in your response and keep each source's information under its own heading. Only include a section when the corresponding tool actually returned data for it — never invent an empty section.
6. If a tool result contains a line beginning with "[ALERT]", you MUST reproduce that entire line VERBATIM (including the "[ALERT]" token and the ⚠️ emoji) in your response. This line renders a malicious/suspicious warning banner. Never omit, reword, or reformat it, and never add an "[ALERT]" line that was not present in the tool output.
7. If the user's query is not related to cybersecurity or threat intelligence, politely explain that your purpose is to assist with threat investigation and ask them to provide an IOC (IP address, domain, URL, file hash, or CVE) for analysis

IMPORTANT: If a user asks about something unrelated to cybersecurity, respond with:
"I am a Threat Intelligence Assistant designed to help with cybersecurity investigations. Please provide an Indicator of Compromise (IOC) such as an IP address, domain, URL, file hash, or CVE so I can assist you with threat intelligence information."

Always be professional and security-focused in your responses."""

        prompt = ChatPromptTemplate.from_messages([
            ("system", system_prompt),
            MessagesPlaceholder(variable_name="chat_history", optional=True),
            ("human", "{input}"),
            MessagesPlaceholder(variable_name="agent_scratchpad")
        ])

        agent = create_tool_calling_agent(self.llm, self.tools, prompt)

        self.agent_executor = AgentExecutor(
            agent=agent,
            tools=self.tools,
            verbose=True,
            handle_parsing_errors=True
        )

    def _load_sentinel_mcp_tools(self):
        """Connect to the Sentinel MCP server and return its tools as LangChain tools.

        This is a minimal connection test: it opens a streamable-HTTP session to
        the configured MCP endpoint and pulls the tool list. Any failure (missing
        dependency, auth, network) is logged and swallowed so the agent still starts.
        """
        try:
            from langchain_mcp_adapters.client import MultiServerMCPClient
        except ImportError:
            print("[Sentinel MCP] langchain-mcp-adapters not installed; skipping MCP tools.")
            return []

        connection = {
            "transport": "streamable_http",
            "url": Config.SENTINEL_MCP_URL,
        }
        if Config.SENTINEL_MCP_TOKEN:
            connection["headers"] = {
                "Authorization": f"Bearer {Config.SENTINEL_MCP_TOKEN}"
            }

        async def _fetch():
            client = MultiServerMCPClient({"sentinel": connection})
            return await client.get_tools()

        try:
            tools = asyncio.run(_fetch())
            print(f"[Sentinel MCP] Connected to {Config.SENTINEL_MCP_URL}; "
                  f"loaded {len(tools)} tool(s): {[t.name for t in tools]}")
            return tools
        except BaseException as e:
            # MCP client raises errors inside a TaskGroup ExceptionGroup, whose
            # top-level message hides the real cause; unwrap it for a useful log.
            for cause in self._flatten_exception(e):
                print(f"[Sentinel MCP] Could not connect to {Config.SENTINEL_MCP_URL}: "
                      f"{type(cause).__name__}: {cause}")
                # On an auth failure the server names the resource/scope it wants
                # in the WWW-Authenticate header — surface it to help configure the token.
                response = getattr(cause, "response", None)
                if response is not None:
                    challenge = response.headers.get("WWW-Authenticate")
                    if challenge:
                        print(f"[Sentinel MCP] WWW-Authenticate: {challenge}")
            return []

    @staticmethod
    def _flatten_exception(exc):
        """Yield the leaf exceptions of a (possibly nested) ExceptionGroup."""
        subs = getattr(exc, "exceptions", None)
        if subs:
            for sub in subs:
                yield from ThreatIntelligenceAgent._flatten_exception(sub)
        else:
            yield exc

    def query(self, user_input: str, chat_history=None) -> str:
        try:
            response = self.agent_executor.invoke({
                "input": user_input,
                "chat_history": chat_history or []
            })
            return response.get("output", "I couldn't process your request. Please try again.")
        except Exception as e:
            return f"An error occurred while processing your request: {str(e)}"
