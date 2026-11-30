import requests
import logging
from config import get_settings

logger = logging.getLogger(__name__)

class ShufflePlaybooks:
    """
    Integration with Shuffle SOAR for playbook execution.
    """
    def __init__(self):
        settings = get_settings()
        self.api_url = settings.SOAR_API_URL
        self.api_key = settings.SOAR_API_KEY

    def execute_playbook(self, playbook_id: str, parameters: dict):
        """Trigger a Shuffle playbook."""
        payload = {
            "playbook_id": playbook_id,
            "parameters": parameters
        }
        headers = {'Authorization': f'Bearer {self.api_key}'} if self.api_key else {}

        try:
            response = requests.post(f"{self.api_url}/api/playbook/execute", json=payload, headers=headers)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error(f"Shuffle playbook execution failed: {e}")
            return None
