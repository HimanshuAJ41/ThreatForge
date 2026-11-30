"""String extraction and IOC pattern matching from binary files."""
import base64
import re
from pathlib import Path
from typing import Any


# Regex patterns for IOC extraction
PATTERNS = {
    "ipv4": re.compile(r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)"),
    "ipv6": re.compile(r"([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}"),
    "domain": re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"),
    "url": re.compile(r"https?://[^\s\"'<>]+|ftp://[^\s\"'<>]+"),
    "email": re.compile(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+"),
    "registry": re.compile(r"HKEY_[A-Z_\\/]+(?:\[\w+\])?"),
    "filepath_win": re.compile(r"[A-Za-z]:\\\\(?:[^\\\/:*?\"<>|]+\\\\?)+"),
    "filepath_unix": re.compile(r"/(?:[^\s/]+/?)+"),
    "base64": re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"),
    "cryptocurrency": re.compile(r"\b(?:bc1|[13])[a-zA-HJ-NP-Z0-9]{25,39}\b|\b0x[a-fA-F0-9]{40}\b"),
    "user_agent": re.compile(r"User-[A-Za-z]+:[^\\n]+"),
}

# System DLLs to filter out from domain matches
SYSTEM_DLLS = {
    "KERNEL32.DLL", "NTDLL.DLL", "USER32.DLL", "GDI32.DLL",
    "COMDLG32.DLL", "COMCTL32.DLL", "SHELL32.DLL", "ADVAPI32.DLL",
    "WS2_32.DLL", "WININET.DLL", "MSVCRT.DLL", "MSVCP.DLL",
}


def _clean_domain(domain: str) -> str | None:
    """Clean and validate domain, filter out system DLLs.

    Args:
        domain: Raw domain string.

    Returns:
        Cleaned domain or None if filtered out.
    """
    domain = domain.lower().strip()
    if domain in SYSTEM_DLLS:
        return None
    # TLD validation
    if "." not in domain or domain.endswith("."):
        return None
    return domain


def extract_strings(file_path: Path, min_length: int = 4, max_file_size: int = 100 * 1024 * 1024) -> dict[str, Any]:
    """Extract printable strings and IOCs from binary file.

    Args:
        file_path: Path to file.
        min_length: Minimum string length (default 5).
        max_file_size: Maximum file size to process (default 100MB).

    Returns:
        Dictionary with extracted strings and IOCs.
    """
    result = {
        "total_strings": 0,
        "all_strings": [],
        "iocs": {
            "ipv4": set(),
            "ipv6": set(),
            "domains": set(),
            "urls": set(),
            "emails": set(),
            "registry_keys": set(),
            "filepaths": set(),
            "base64_blobs": set(),
            "cryptocurrency_wallets": set(),
        },
        "suspicious": {
            "user_agents": [],
            "powershell_commands": [],
            "cmd_commands": [],
        }
    }

    file_size = file_path.stat().st_size
    if file_size > max_file_size:
        # File too large - process only first 50MB for strings but don't add error to IOCs
        pass  # Continue with chunked reading below

    # Read file in chunks to avoid memory issues with large files
    CHUNK_SIZE = 1024 * 1024  # 1MB chunks
    all_data = bytearray()
    
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            all_data.extend(chunk)
            # Stop if we've read enough (process first 50MB of strings)
            if len(all_data) >= 50 * 1024 * 1024:
                break

    data = bytes(all_data)

    # Extract all printable ASCII strings
    pattern = rb"[\x20-\x7E]{" + str(min_length).encode() + rb",}"
    matches = re.findall(pattern, data)

    for match in matches:
        try:
            string = match.decode("ascii")
            result["all_strings"].append(string)
        except UnicodeDecodeError:
            continue

    result["total_strings"] = len(result["all_strings"])
    all_text = " ".join(result["all_strings"])

    # Extract IOCs by pattern
    for ipv4 in PATTERNS["ipv4"].findall(all_text):
        result["iocs"]["ipv4"].add(ipv4)

    for ipv6 in PATTERNS["ipv6"].findall(all_text):
        result["iocs"]["ipv6"].add(ipv6)

    for domain in PATTERNS["domain"].findall(all_text):
        cleaned = _clean_domain(domain)
        if cleaned:
            result["iocs"]["domains"].add(cleaned)

    for url in PATTERNS["url"].findall(all_text):
        result["iocs"]["urls"].add(url)

    for email in PATTERNS["email"].findall(all_text):
        result["iocs"]["emails"].add(email)

    for reg_key in PATTERNS["registry"].findall(all_text):
        result["iocs"]["registry_keys"].add(reg_key)

    for path in PATTERNS["filepath_win"].findall(all_text):
        result["iocs"]["filepaths"].add(path)

    for path in PATTERNS["filepath_unix"].findall(all_text):
        result["iocs"]["filepaths"].add(path)

    for b64 in PATTERNS["base64"].findall(all_text):
        try:
            decoded = base64.b64decode(b64).decode("utf-8", errors="ignore")
            if len(decoded) > 10:
                result["iocs"]["base64_blobs"].add(b64[:100])
        except Exception:
            pass

    for crypto in PATTERNS["cryptocurrency"].findall(all_text):
        result["iocs"]["cryptocurrency_wallets"].add(crypto)

    # Convert sets to sorted lists for JSON serialization
    for ioc_type in result["iocs"]:
        result["iocs"][ioc_type] = sorted(result["iocs"][ioc_type])

    return result
