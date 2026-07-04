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
