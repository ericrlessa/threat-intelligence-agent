from flask import Flask, render_template, request, jsonify, send_file
from config import Config
from agent.threat_intel_agent import ThreatIntelligenceAgent
from ioc_export_service import IOCExportService
from datetime import datetime

app = Flask(__name__)
app.config['SECRET_KEY'] = Config.SECRET_KEY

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

        if not user_message:
            return jsonify({'error': 'No message provided'}), 400

        response = agent.query(user_message)

        return jsonify({'response': response})

    except Exception as e:
        print(f"Error in chat endpoint: {str(e)}")
        return jsonify({'error': 'Internal server error'}), 500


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
