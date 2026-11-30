import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

class CowrieParser:
    """
    Parses Cowrie honeypot logs.
    """
    def parse_log_line(self, line: str):
        """Parse a single JSON log line from Cowrie."""
        try:
            data = json.loads(line)
            return {
                "event": data.get("eventid"),
                "src_ip": data.get("src_ip"),
                "username": data.get("session", {}).get("username"),
                "password": data.get("session", {}).get("password"),
                "timestamp": data.get("timestamp")
            }
        except json.JSONDecodeError:
            return None

    def ingest_logs(self, log_path: str):
        """Ingest all logs from a file."""
        findings = []
        with open(log_path, 'r') as f:
            for line in f:
                parsed = self.parse_log_line(line)
                if parsed:
                    findings.append(parsed)
        return findings
