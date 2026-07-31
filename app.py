from flask import Flask, render_template, request, jsonify, send_file, Response
from config import Config
from agent.threat_intel_agent import ThreatIntelligenceAgent
from ioc_export_service import IOCExportService
from jira_service import JiraService
from langchain_core.messages import HumanMessage, AIMessage
from datetime import datetime
import json
import time
from threading import Thread, Lock
from queue import Queue
from io import BytesIO  # We added this line to handle the Excel file download

app = Flask(__name__)
app.config['SECRET_KEY'] = Config.SECRET_KEY

# Global queue for progress updates (keyed by the ephemeral per-message session id)
progress_queues = {}

# Per-conversation chat history, keyed by a stable conversation id sent by the
# client. This gives the agent short-term memory, which the human-in-the-loop
# Jira flow relies on: the agent shows a draft on one turn and only creates the
# issue after the user confirms on a later turn. Guarded by a lock because the
# agent runs in a background thread.
conversation_histories = {}
conversation_histories_lock = Lock()

# Cap on how many messages we retain per conversation so memory does not grow
# unbounded (kept generous enough for a multi-turn confirmation exchange).
MAX_HISTORY_MESSAGES = 20

try:
    Config.validate()
    agent = ThreatIntelligenceAgent()
    ioc_export_service = IOCExportService()
except ValueError as e:
    print(f"Configuration Error: {e}")
    print("Please ensure you have created a .env file with all required API keys.")
    exit(1)


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/chat', methods=['POST'])
def chat():
    try:
        data = request.get_json()
        user_message = data.get('message', '')
        session_id = data.get('session_id', str(time.time()))
        # Stable conversation id for chat memory. Falls back to the per-message
        # session id when a client does not send one (memory then simply resets
        # each message, preserving the previous stateless behavior).
        conversation_id = data.get('conversation_id') or session_id

        if not user_message:
            return jsonify({'error': 'No message provided'}), 400

        # Snapshot the conversation history for this turn (list of LangChain
        # messages). A copy is used so the background thread reads a stable view.
        with conversation_histories_lock:
            chat_history = list(conversation_histories.get(conversation_id, []))

        # Create a queue for this session
        progress_queue = Queue()
        progress_queues[session_id] = progress_queue

        def run_agent():
            try:
                # Monkey patch the tools to send progress updates
                def create_wrapper(original_func, tool_name):
                    def wrapped_run(*args, **kwargs):
                        # Map tool names to user-friendly messages
                        messages = {
                            'virustotal_ip_lookup': '🔍 Querying VirusTotal database...',
                            'alienvault_hostname_lookup': '🛡️ Analyzing hostname with AlienVault OTX...',
                            'alienvault_domain_lookup': '🛡️ Investigating domain in AlienVault OTX...',
                            'alienvault_url_lookup': '🛡️ Scanning URL with AlienVault OTX...',
                            'alienvault_file_hash_lookup': '🛡️ Examining file hash in AlienVault OTX...',
                            'alienvault_cve_lookup': '🛡️ Retrieving CVE intelligence from AlienVault OTX...',
                            'splunk_siem_lookup': '📊 Searching internal SIEM logs with Splunk...',
                            'create_jira_issue': '🎫 Preparing Jira issue...'
                        }

                        progress_message = messages.get(tool_name, f'🔍 Querying {tool_name}...')
                        progress_queue.put({'type': 'progress', 'message': progress_message})

                        return original_func(*args, **kwargs)
                    return wrapped_run

                for tool in agent.tools:
                    tool._run = create_wrapper(tool._run, tool.name)

                response = agent.query(user_message, chat_history=chat_history)

                # Persist this turn so later messages (e.g. a Jira confirmation)
                # have the earlier context. Trim to the most recent messages.
                with conversation_histories_lock:
                    history = conversation_histories.get(conversation_id, [])
                    history.append(HumanMessage(content=user_message))
                    history.append(AIMessage(content=response))
                    conversation_histories[conversation_id] = history[-MAX_HISTORY_MESSAGES:]

                progress_queue.put({'type': 'complete', 'response': response})
            except Exception as e:
                progress_queue.put({'type': 'error', 'message': str(e)})

        # Start agent in background thread
        thread = Thread(target=run_agent)
        thread.start()

        return jsonify({'session_id': session_id})

    except Exception as e:
        print(f"Error in chat endpoint: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/chat/stream/<session_id>')
def chat_stream(session_id):
    """Stream progress updates for a chat session."""
    def generate():
        if session_id not in progress_queues:
            yield f"data: {json.dumps({'type': 'error', 'message': 'Invalid session'})}\n\n"
            return

        progress_queue = progress_queues[session_id]

        while True:
            try:
                message = progress_queue.get(timeout=30)
                yield f"data: {json.dumps(message)}\n\n"

                if message['type'] in ['complete', 'error']:
                    # Cleanup
                    if session_id in progress_queues:
                        del progress_queues[session_id]
                    break
            except:
                # Timeout - send keepalive
                yield f"data: {json.dumps({'type': 'keepalive'})}\n\n"

    return Response(generate(), mimetype='text/event-stream')


def parse_and_validate_dates(data):
    """
    Extract and validate dates from a request payload.

    Returns (validated_dates, title_str, error_response). On success error_response
    is None; on failure validated_dates/title_str are None and error_response is a
    (jsonify, status_code) tuple ready to return.
    """
    # Check for multiple dates first, fall back to a single date string
    date_list = data.get('dates', [])
    single_date = data.get('date', '')

    if single_date and not date_list:
        date_list = [single_date]

    if not date_list:
        return None, None, (jsonify({'error': 'No dates provided'}), 400)

    validated_dates = []
    for d_str in date_list:
        d_str = d_str.strip()
        if not d_str:
            continue
        try:
            datetime.strptime(d_str, '%Y-%m-%d')
            validated_dates.append(d_str)
        except ValueError:
            return None, None, (jsonify({'error': f"Invalid date format: '{d_str}'. Use YYYY-MM-DD"}), 400)

    if not validated_dates:
        return None, None, (jsonify({'error': 'No valid dates provided'}), 400)

    if len(validated_dates) > 5:
        return None, None, (jsonify({'error': 'You can select a maximum of 5 days at a time to prevent large file sizes.'}), 400)

    if len(validated_dates) == 1:
        title_str = validated_dates[0]
    else:
        sorted_dates = sorted(validated_dates)
        title_str = f"{sorted_dates[0]}_to_{sorted_dates[-1]}"

    return validated_dates, title_str, None


def _export_iocs_to_excel(include_vt: bool):
    """
    Shared IOC-to-Excel export flow used by both export endpoints.

    Validates the requested dates, fetches the AlienVault IOCs and returns a
    Flask response streaming the generated .xlsx file. When ``include_vt`` is
    True each IOC is additionally enriched with VirusTotal detection stats;
    when False only the raw AlienVault data is exported.
    """
    data = request.get_json() or {}

    # Validate dates (shared with the Jira ticket feature)
    validated_dates, title_str, error = parse_and_validate_dates(data)
    if error:
        return error

    # Fetch IOCs using our multi-date tool
    pulses = ioc_export_service.fetch_iocs_for_multiple_dates(validated_dates)

    if not pulses:
        return jsonify({'error': "No IOCs found for the selected dates"}), 404

    # Generate Excel file
    excel_file = ioc_export_service.generate_excel(pulses, title_str, include_vt=include_vt)

    # Send file
    filename = f"IOCs_{title_str}.xlsx"
    return send_file(
        excel_file,
        mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        as_attachment=True,
        download_name=filename
    )


@app.route('/export-iocs', methods=['POST'])
def export_iocs():
    """Export IOCs (enriched with VirusTotal) for multiple dates to Excel (Max 5 days)."""
    try:
        return _export_iocs_to_excel(include_vt=True)
    except Exception as e:
        print(f"Error in export-iocs endpoint: {str(e)}")
        return jsonify({'error': f'Error exporting IOCs: {str(e)}'}), 500


@app.route('/export-iocs-alienvault', methods=['POST'])
def export_iocs_alienvault():
    """Export AlienVault-only IOCs for multiple dates to Excel (no VirusTotal enrichment)."""
    try:
        return _export_iocs_to_excel(include_vt=False)
    except Exception as e:
        print(f"Error in export-iocs-alienvault endpoint: {str(e)}")
        return jsonify({'error': f'Error exporting IOCs: {str(e)}'}), 500


@app.route('/create-jira-tickets', methods=['POST'])
def create_jira_tickets():
    """Create SIEM, Email Security, and Network Security Jira tickets from IOCs for the selected dates."""
    try:
        data = request.get_json() or {}

        # Reuse the same date validation as the Excel export.
        validated_dates, title_str, error = parse_and_validate_dates(data)
        if error:
            return error

        # Instantiate JiraService lazily so missing Jira config only blocks this feature.
        try:
            jira_service = JiraService()
        except ValueError as e:
            return jsonify({'error': str(e)}), 400

        # Reuse the existing IOC retrieval logic.
        pulses = ioc_export_service.fetch_iocs_for_multiple_dates(validated_dates)

        if not pulses:
            return jsonify({'error': 'No IOCs found for the selected dates'}), 404

        date_label = title_str.replace('_', ' ')
        result = jira_service.create_tickets(pulses, date_label)

        # If no ticket was created successfully, report as a failure.
        any_success = any(r.get('success') for r in result['results'])
        status_code = 200 if any_success else 502

        return jsonify(result), status_code

    except Exception as e:
        print(f"Error in create-jira-tickets endpoint: {str(e)}")
        return jsonify({'error': f'Error creating Jira tickets: {str(e)}'}), 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
