import subprocess
import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

class VolatilityWrapper:
    """
    Wrapper for Volatility 3 CLI.
    Expected to have vol.py installed and available in PATH.
    """
    def __init__(self, vol_path: str = "vol.py"):
        self.vol_path = vol_path

    def run_plugin(self, image_path: str, plugin: str, args: list = None):
        """Run a specific Volatility 3 plugin."""
        cmd = [self.vol_path, "-gc", "-o", "json", plugin, f"--image", image_path]
        if args:
            cmd.extend(args)

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return json.loads(result.stdout)
        except subprocess.CalledProcessError as e:
            logger.error(f"Volatility plugin {plugin} failed: {e.stderr}")
            return None
        except json.JSONDecodeError:
            logger.error(f"Volatility plugin {plugin} returned invalid JSON")
            return None

    def detect_injected_code(self, image_path: str):
        """Use malfind plugin to detect injected code."""
        return self.run_plugin(image_path, "windows.malfind")

    def list_hidden_processes(self, image_path: str):
        """Use psxview to find hidden processes."""
        return self.run_plugin(image_path, "windows.psxview")
