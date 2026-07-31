import os
from dotenv import load_dotenv

load_dotenv()

class Config:
    OPENAI_API_KEY = os.getenv('OPENAI_API_KEY')
    VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
    ALIENVAULT_API_KEY = os.getenv('ALIENVAULT_API_KEY')

    LLM_MODEL = os.getenv('LLM_MODEL', 'gpt-4o-mini')
    LLM_TEMPERATURE = float(os.getenv('LLM_TEMPERATURE', '0.3'))

    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')

    # Jira configuration (never hardcode credentials)
    JIRA_URL = os.getenv('JIRA_URL')                    # e.g. https://your-domain.atlassian.net
    JIRA_EMAIL = os.getenv('JIRA_EMAIL')                # Jira account email
    JIRA_API_TOKEN = os.getenv('JIRA_API_TOKEN')        # Jira API token
    JIRA_PROJECT_KEY = os.getenv('JIRA_PROJECT_KEY')    # e.g. SEC (or a numeric project id)
    JIRA_ISSUE_TYPE_ID = os.getenv('JIRA_ISSUE_TYPE_ID', '10010')  # default issue type id
    JIRA_LABELS = os.getenv('JIRA_LABELS', 'threat-intel,ioc')     # comma-separated labels

    # Microsoft Sentinel MCP configuration (optional; used to load remote MCP tools)
    SENTINEL_MCP_URL = os.getenv('SENTINEL_MCP_URL', 'https://sentinel.microsoft.com/mcp/data-exploration')
    SENTINEL_MCP_TOKEN = os.getenv('SENTINEL_MCP_TOKEN')  # Entra ID bearer token, if required
    SENTINEL_MCP_ENABLED = os.getenv('SENTINEL_MCP_ENABLED', 'true').lower() == 'true'

    @classmethod
    def validate(cls):
        missing = []
        if not cls.OPENAI_API_KEY:
            missing.append('OPENAI_API_KEY')
        if not cls.VIRUSTOTAL_API_KEY:
            missing.append('VIRUSTOTAL_API_KEY')
        if not cls.ALIENVAULT_API_KEY:
            missing.append('ALIENVAULT_API_KEY')

        if missing:
            raise ValueError(f"Missing required environment variables: {', '.join(missing)}")

    @classmethod
    def validate_jira(cls):
        """Validate Jira-specific configuration. Called only when Jira features are used."""
        missing = []
        if not cls.JIRA_URL:
            missing.append('JIRA_URL')
        if not cls.JIRA_EMAIL:
            missing.append('JIRA_EMAIL')
        if not cls.JIRA_API_TOKEN:
            missing.append('JIRA_API_TOKEN')
        if not cls.JIRA_PROJECT_KEY:
            missing.append('JIRA_PROJECT_KEY')

        if missing:
            raise ValueError(f"Missing required Jira environment variables: {', '.join(missing)}")
