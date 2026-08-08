# Threat Intelligence Agent

A chatbot designed to assist cybersecurity professionals with Threat Intelligence investigations. It queries indicators of compromise (IOCs) using VirusTotal and AlienVault OTX APIs.

## Features

- **Modern Web Interface**: Clean, intuitive chat interface built with Flask
- **LangChain Agent**: Intelligent agent that decides which tools to use based on user queries
- **Multiple IOC Types Supported**:
  - IP addresses (VirusTotal)
  - Domains (AlienVault OTX)
  - Hostnames (AlienVault OTX)
  - URLs (AlienVault OTX)
  - File hashes - MD5, SHA1, SHA256 (AlienVault OTX)
  - CVEs (AlienVault OTX)

## Architecture

![Threat Intelligence Agent — System Architecture](docs/architecture.png)

The system is organized into five layers:

1. **User** — a security analyst who drives investigations and approves human-in-the-loop actions.
2. **Presentation Layer** — a chatbot web UI (HTML/JS) that talks to the backend over REST/HTTP and receives live progress updates via Server-Sent Events (SSE).
3. **Application Layer (Flask + LangChain)** — the Flask REST API and the LangChain `AgentExecutor` (tool-calling agent) with its tools: AlienVault OTX, VirusTotal, Splunk SIEM, and a confirmation-gated Create Jira Issue tool. The **Human-in-the-Loop** confirmation is an application-layer control (the `confirmed` flag in the Jira tool plus the agent prompt): it drafts the issue, surfaces it to the user through the chatbot, and only creates the ticket after explicit confirmation.
4. **Reasoning Engine** — the LLM (ChatOpenAI / GPT-4o-mini) reached over the OpenAI tool-calling API for reasoning and summarization.
5. **External Services** — AlienVault OTX, VirusTotal, Splunk SIEM, and Jira, each reached over REST/HTTPS.

The diagram source is in [`docs/architecture.dot`](docs/architecture.dot) (Graphviz). Regenerate the image with:

```bash
dot -Tpng -Gdpi=200 docs/architecture.dot -o docs/architecture.png
```

## Setup

### Prerequisites

- Python 3.8 or higher
- API keys for:
  - OpenAI (for GPT-4o-mini or other models)
  - VirusTotal
  - AlienVault OTX

### Installation

1. Clone the repository and navigate to the project directory:
```bash
cd threat-intelligence-agent
```

2. Create a virtual environment:
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. Install dependencies:
```bash
pip install -r requirements.txt
```

4. Create a `.env` file from the example:
```bash
cp .env.example .env
```

5. Edit the `.env` file and configure the environment variables:
```
# --- API Keys (required) ---
OPENAI_API_KEY=your_openai_api_key_here
VIRUSTOTAL_API_KEY=your_virustotal_api_key_here
ALIENVAULT_API_KEY=your_alienvault_api_key_here

# --- LLM Configuration ---
LLM_MODEL=gpt-4o-mini
LLM_TEMPERATURE=0.3

# --- Splunk SIEM Configuration (optional) ---
# Enables the "SIEM Analysis" step. When unset, the chatbot still works and
# simply skips the SIEM step.
SPLUNK_HOST=localhost
SPLUNK_PORT=8089
SPLUNK_USERNAME=admin
SPLUNK_PASSWORD=your_splunk_password_here
# Default search scope; add more comma-separated indexes as needed.
SPLUNK_INDEX=main
SPLUNK_ADDITIONAL_INDEXES=
# Allow self-signed certificates in development (curl -k equivalent).
SPLUNK_VERIFY_SSL=false
# Seconds to wait for a dispatched search to complete.
SPLUNK_SEARCH_TIMEOUT=30

# --- Jira Configuration (required only for the "Create Jira Tickets" feature) ---
JIRA_URL=https://your-domain.atlassian.net
JIRA_EMAIL=email@example.com
JIRA_API_TOKEN=your_jira_api_token_here
JIRA_PROJECT_KEY=SEC
JIRA_ISSUE_TYPE_ID=10010
JIRA_LABELS=threat-intel,ioc
```

> The three API keys are the only required variables. Splunk and Jira settings are optional — the app runs without them and simply disables the SIEM and Jira ticket features. A `SECRET_KEY` can also be set for the Flask session (defaults to a development value if omitted).

### Running the Application

Start the Flask web server:
```bash
python app.py
```

The application will be available at `http://localhost:5000`

## Usage Examples

Ask the chatbot about IOCs:

- "Check IP address 8.8.8.8"
- "Is domain example.com malicious?"
- "Look up URL https://suspicious-site.com"
- "Check file hash 44d88612fea8a8f36de82e1278abb02f"
- "Tell me about CVE-2021-44228"

## Configuration

The LLM model can be changed in the `.env` file:
```
LLM_MODEL=gpt-4o-mini
LLM_TEMPERATURE=0.3
```

You can replace `gpt-4o-mini` with other OpenAI models or configure it to use different providers by modifying `agent/threat_intel_agent.py`.

## Project Structure

```
threat-intelligence-agent/
├── app.py                      # Flask application
├── config.py                   # Configuration management
├── requirements.txt            # Python dependencies
├── .env.example               # Example environment variables
├── agent/
│   └── threat_intel_agent.py # LangChain agent implementation
├── tools/
│   ├── virustotal_tool.py     # VirusTotal API tool
│   └── alienvault_tools.py    # AlienVault OTX API tools
├── templates/
│   └── index.html             # Web interface HTML
└── static/
    └── style.css              # Web interface styles
```

## Security Notes

- Never commit the `.env` file to version control
- API keys are loaded from environment variables
- The `.gitignore` file prevents sensitive files from being committed

## License

This project is for educational and professional cybersecurity use.
