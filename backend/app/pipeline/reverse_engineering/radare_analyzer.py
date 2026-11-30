import subprocess
import logging

logger = logging.getLogger(__name__)

class Radare2Wrapper:
    """
    Radare2 wrapper for binary analysis.
    """
    def __init__(self):
        pass

    def get_strings(self, binary_path: str):
        """Extract strings using radare2."""
        cmd = ["r2", "-qc", f"izz", binary_path]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout.splitlines()
        except subprocess.CalledProcessError as e:
            logger.error(f"Radare2 strings failed: {e.stderr}")
            return []

    def get_cfg(self, binary_path: str):
        """Extract Control Flow Graph using r2."""
        cmd = ["r2", "-qc", "agaf", binary_path]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError as e:
            logger.error(f"Radare2 CFG failed: {e.stderr}")
            return None
