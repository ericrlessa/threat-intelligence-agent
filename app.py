from flask import Flask, render_template, request, jsonify
from config import Config
from agent.threat_intel_agent import ThreatIntelligenceAgent

app = Flask(__name__)
app.config['SECRET_KEY'] = Config.SECRET_KEY

try:
    Config.validate()
    agent = ThreatIntelligenceAgent()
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


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
