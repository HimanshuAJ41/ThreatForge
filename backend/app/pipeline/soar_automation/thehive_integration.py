import requests
import logging
from config import get_settings

logger = logging.getLogger(__name__)

class TheHiveIntegration:
    """
    Integration with TheHive for case management.
    """
    def __init__(self):
        settings = get_settings()
        self.api_url = settings.SOAR_API_URL
        self.api_key = settings.SOAR_API_KEY

    def create_case(self, title: str, description: str, severity: int = 2):
        """Create a new case in TheHive."""
        payload = {
            "title": title,
            "description": description,
            "severity": severity,
            "type": "malware"
        }
        headers = {'Authorization': f'Bearer {self.api_key}'} if self.api_key else {}

        try:
            response = requests.post(f"{self.api_url}/api/case", json=payload, headers=headers)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error(f"TheHive case creation failed: {e}")
            return None
