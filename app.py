from flask import Flask, render_template, request, jsonify, send_file, Response
from config import Config
from agent.threat_intel_agent import ThreatIntelligenceAgent
from ioc_export_service import IOCExportService
from datetime import datetime
import json
import time
from threading import Thread
from queue import Queue

app = Flask(__name__)
app.config['SECRET_KEY'] = Config.SECRET_KEY

# Global queue for progress updates
progress_queues = {}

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

        if not user_message:
            return jsonify({'error': 'No message provided'}), 400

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
                            'alienvault_cve_lookup': '🛡️ Retrieving CVE intelligence from AlienVault OTX...'
                        }

                        progress_message = messages.get(tool_name, f'🔍 Querying {tool_name}...')
                        progress_queue.put({'type': 'progress', 'message': progress_message})

                        return original_func(*args, **kwargs)
                    return wrapped_run

                for tool in agent.tools:
                    tool._run = create_wrapper(tool._run, tool.name)

                response = agent.query(user_message)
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


@app.route('/export-iocs', methods=['POST'])
def export_iocs():
    """Export IOCs updated on a specific date to Excel."""
    try:
        data = request.get_json()
        date_str = data.get('date', '')

        if not date_str:
            return jsonify({'error': 'No date provided'}), 400

        # Validate date format
        try:
            datetime.strptime(date_str, '%Y-%m-%d')
        except ValueError:
            return jsonify({'error': 'Invalid date format. Use YYYY-MM-DD'}), 400

        # Fetch IOCs
        pulses = ioc_export_service.fetch_iocs_for_date(date_str)

        if not pulses:
            return jsonify({'error': f'No IOCs found for date {date_str}'}), 404

        # Generate Excel file
        excel_file = ioc_export_service.generate_excel(pulses, date_str)

        # Send file
        filename = f"IOCs_{date_str}.xlsx"
        return send_file(
            excel_file,
            mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            as_attachment=True,
            download_name=filename
        )

    except Exception as e:
        print(f"Error in export-iocs endpoint: {str(e)}")
        return jsonify({'error': f'Error exporting IOCs: {str(e)}'}), 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
