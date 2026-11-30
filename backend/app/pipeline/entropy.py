"""Shannon entropy calculation per PE section."""
import math
from pathlib import Path
from typing import Any

import pefile


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of a byte string.

    Args:
        data: Raw bytes.

    Returns:
        Entropy value between 0 and 8.
    """
    if not data:
        return 0.0

    byte_counts = [0] * 256
    for byte in data:
        byte_counts[byte] += 1

    length = len(data)
    entropy = 0.0
    for count in byte_counts:
        if count == 0:
            continue
        freq = count / length
        entropy -= freq * math.log2(freq)
    return entropy


def analyze_entropy(file_path: Path) -> dict[str, Any]:
    """Analyze entropy for each PE section.

    Args:
        file_path: Path to PE file.

    Returns:
        Dictionary with overall and per-section entropy data.
    """
    result = {
        "overall_entropy": 0.0,
        "average_section_entropy": 0.0,
        "sections": [],
        "flags": [],
    }

    try:
        pe = pefile.PE(str(file_path))
    except pefile.PEFormatError:
        # Not a valid PE file - return default result
        result["flags"].append("NOT_A_PE_FILE")
        return result

    total_data = b""
    section_entropies = []

    for section in pe.sections:
        name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
        data = section.get_data()
        total_data += data
        entropy = round(calculate_entropy(data), 4)
        section_entropies.append(entropy)

        section_info = {
            "name": name,
            "entropy": entropy,
            "flags": [],
        }

        if entropy > 7.0:
            section_info["flags"].append("PACKED")
            result["flags"].append(f"section {name}: PACKED (entropy={entropy})")
        elif entropy > 6.5:
            section_info["flags"].append("SUSPICIOUS")
            result["flags"].append(f"section {name}: SUSPICIOUS (entropy={entropy})")

        result["sections"].append(section_info)

    if total_data:
        result["overall_entropy"] = round(calculate_entropy(total_data), 4)

    if section_entropies:
        result["average_section_entropy"] = round(sum(section_entropies) / len(section_entropies), 4)

    pe.close()
    return result
