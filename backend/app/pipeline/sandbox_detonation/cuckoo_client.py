import requests
import logging
import os
from config import get_settings

logger = logging.getLogger(__name__)

class CuckooClient:
    """
    Lazy wrapper for Cuckoo Sandbox API.
    Cuckoo typically uses a REST API for task submission and result retrieval.
    """
    def __init__(self):
        settings = get_settings()
        self.base_url = os.getenv("CUCKOO_URL", "http://localhost:8080/api")
        self.api_key = os.getenv("CUCKOO_API_KEY", "")

    def submit_sample(self, sample_path: str, timeout: int = 300):
        """Submit a sample for analysis."""
        try:
            # Simplified submission: In reality, Cuckoo needs a multipart upload
            files = {'file': open(sample_path, 'rb')}
            data = {'timeout': timeout}
            headers = {'Authorization': f'Bearer {self.api_key}'} if self.api_key else {}

            response = requests.post(f"{self.base_url}/tasks/submit/file", files=files, data=data, headers=headers)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error(f"Cuckoo submission failed: {e}")
            return None

    def get_report(self, task_id: str):
        """Retrieve analysis report for a task."""
        try:
            headers = {'Authorization': f'Bearer {self.api_key}'} if self.api_key else {}
            response = requests.get(f"{self.base_url}/tasks/report/{task_id}/json", headers=headers)
            response.raise_for_status()
            return response.json()
        except Exception as e:
            logger.error(f"Cuckoo report retrieval failed: {e}")
            return None

    def check_status(self, task_id: str):
        """Check if the analysis is complete."""
        try:
            headers = {'Authorization': f'Bearer {self.api_key}'} if self.api_key else {}
            response = requests.get(f"{self.base_url}/tasks/report/{task_id}/status", headers=headers)
            response.raise_for_status()
            return response.json().get('status')
        except Exception as e:
            logger.error(f"Cuckoo status check failed: {e}")
            return "ERROR"
