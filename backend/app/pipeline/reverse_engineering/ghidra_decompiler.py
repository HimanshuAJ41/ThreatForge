import subprocess
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

class GhidraWrapper:
    """
    Headless Ghidra wrapper.
    Requires GHIDRA_INSTALL_DIR to be set.
    """
    def __init__(self, install_dir: str = None):
        self.install_dir = install_dir or "/opt/ghidra"
        self.analyze_script = Path(self.install_dir) / "scripts/analyze.py"

    def decompile_function(self, binary_path: str, func_name: str):
        """Decompile a specific function using Ghidra headless analyzer."""
        cmd = [
            f"{self.install_dir}/support/analyzeHeadless",
            "project_dir",
            "project_name",
            "-import", binary_path,
            "-postScript", str(self.analyze_script),
            f"-params", f"function={func_name}"
        ]
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError as e:
            logger.error(f"Ghidra analysis failed: {e.stderr}")
            return None
