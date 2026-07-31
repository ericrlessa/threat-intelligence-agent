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

    # Splunk SIEM configuration (never hardcode credentials).
    # Splunk is an optional enrichment source: when it is not configured the
    # chatbot still works, it simply skips the SIEM Analysis step.
    SPLUNK_HOST = os.getenv('SPLUNK_HOST')                          # e.g. localhost
    SPLUNK_PORT = os.getenv('SPLUNK_PORT', '8089')                 # management/REST port
    SPLUNK_USERNAME = os.getenv('SPLUNK_USERNAME', 'admin')        # REST API user
    SPLUNK_PASSWORD = os.getenv('SPLUNK_PASSWORD')                 # REST API password
    # Default search scope. Additional indexes can be added for future
    # environments without code changes (comma-separated).
    SPLUNK_INDEX = os.getenv('SPLUNK_INDEX', 'main')
    SPLUNK_ADDITIONAL_INDEXES = os.getenv('SPLUNK_ADDITIONAL_INDEXES', '')
    # Allow self-signed certificates in development environments (curl -k).
    SPLUNK_VERIFY_SSL = os.getenv('SPLUNK_VERIFY_SSL', 'false').lower() in ('1', 'true', 'yes')
    # Seconds to wait for a dispatched search to complete before timing out.
    SPLUNK_SEARCH_TIMEOUT = int(os.getenv('SPLUNK_SEARCH_TIMEOUT', '30'))

    # Jira configuration (never hardcode credentials)
    JIRA_URL = os.getenv('JIRA_URL')                    # e.g. https://your-domain.atlassian.net
    JIRA_EMAIL = os.getenv('JIRA_EMAIL')                # Jira account email
    JIRA_API_TOKEN = os.getenv('JIRA_API_TOKEN')        # Jira API token
    JIRA_PROJECT_KEY = os.getenv('JIRA_PROJECT_KEY')    # e.g. SEC (or a numeric project id)
    JIRA_ISSUE_TYPE_ID = os.getenv('JIRA_ISSUE_TYPE_ID', '10010')  # default issue type id
    JIRA_LABELS = os.getenv('JIRA_LABELS', 'threat-intel,ioc')     # comma-separated labels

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
    def splunk_configured(cls) -> bool:
        """Return True when the minimum Splunk connection settings are present.

        Splunk enrichment is optional; callers use this to skip the SIEM
        Analysis step gracefully when Splunk is not configured.
        """
        return bool(cls.SPLUNK_HOST and cls.SPLUNK_USERNAME and cls.SPLUNK_PASSWORD)

    @classmethod
    def validate_splunk(cls):
        """Validate Splunk-specific configuration. Called only when SIEM features are used."""
        missing = []
        if not cls.SPLUNK_HOST:
            missing.append('SPLUNK_HOST')
        if not cls.SPLUNK_USERNAME:
            missing.append('SPLUNK_USERNAME')
        if not cls.SPLUNK_PASSWORD:
            missing.append('SPLUNK_PASSWORD')

        if missing:
            raise ValueError(f"Missing required Splunk environment variables: {', '.join(missing)}")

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
