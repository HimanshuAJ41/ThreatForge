"""Script Heuristics Analyzer for detecting malicious patterns in scripts (.bat, .ps1, .vbs, .sh, .js, etc.)."""
import re
from pathlib import Path
from typing import Any

# Supported script file extensions
SCRIPT_EXTENSIONS = {".bat", ".cmd", ".ps1", ".vbs", ".js", ".sh", ".vbe", ".wsf", ".py", ".bash"}

# Rule categories with pattern lists, descriptions, and risk weights
SCRIPT_RULES = [
    {
        "id": "WIFI_STEALER",
        "category": "Credential Theft",
        "severity": "CRITICAL",
        "weight": 4.0,
        "description": "Attempts to extract stored Wi-Fi profiles and cleartext passwords",
        "patterns": [
            r"netsh\s+wlan\s+show\s+profile.*key\s*=\s*clear",
            r"netsh\s+wlan\s+export\s+profile.*key\s*=\s*clear",
            r"Get-NetWirelessProfile",
        ]
    },
    {
        "id": "CREDENTIAL_DUMPING",
        "category": "Credential Theft",
        "severity": "CRITICAL",
        "weight": 4.0,
        "description": "Attempts to dump credentials from SAM, LSASS, or Windows Vault",
        "patterns": [
            r"mimikatz",
            r"sekurlsa",
            r"reg\s+save\s+hklm\\sam",
            r"reg\s+save\s+hklm\\system",
            r"vaultcmd",
            r"rundll32.*comsvcs.*MiniDump",
        ]
    },
    {
        "id": "POWERSHELL_ENCODED",
        "category": "Obfuscation & Execution",
        "severity": "HIGH",
        "weight": 2.5,
        "description": "Executes obfuscated or base64-encoded PowerShell payloads",
        "patterns": [
            r"powershell.*-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{10,}",
            r"\[Convert\]::FromBase64String",
            r"Invoke-Expression.*FromBase64String",
            r"iex\s*\(?\s*\[System\.Text\.Encoding\]",
        ]
    },
    {
        "id": "DOWNLOAD_CRADLE",
        "category": "Command & Control / Stager",
        "severity": "HIGH",
        "weight": 2.5,
        "description": "Downloads external payload or executable via command cradle",
        "patterns": [
            r"certutil.*-(?:urlcache|decode)",
            r"bitsadmin.*/transfer",
            r"Invoke-WebRequest",
            r"\(New-Object\s+Net\.WebClient\)\.Download(?:File|String)",
            r"curl\s+-[oO]",
            r"wget\s+-[oO]",
        ]
    },
    {
        "id": "DEFENSE_EVASION",
        "category": "Defense Evasion",
        "severity": "HIGH",
        "weight": 3.0,
        "description": "Attempts to disable security controls or shadow copies",
        "patterns": [
            r"Set-MpPreference.*-DisableRealtimeMonitoring\s+\$true",
            r"Add-MpPreference.*-ExclusionPath",
            r"vssadmin\s+delete\s+shadows",
            r"wbadmin\s+delete\s+catalog",
            r"bcdedit.*/set.*recoveryenabled\s+no",
            r"taskkill.*/f.*/im\s+(?:msmpeng|defender|avp|cb\.exe)",
        ]
    },
    {
        "id": "PERSISTENCE_TAMPERING",
        "category": "Persistence",
        "severity": "MEDIUM",
        "weight": 2.0,
        "description": "Modifies system startup, scheduled tasks, or user accounts",
        "patterns": [
            r"reg\s+add.*\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            r"schtasks.*/create",
            r"sc\s+create",
            r"net\s+user\s+/add",
            r"net\s+localgroup\s+administrators.*\/add",
        ]
    },
    {
        "id": "SUSPICIOUS_SYSTEM_EXECUTION",
        "category": "Execution",
        "severity": "MEDIUM",
        "weight": 1.5,
        "description": "Executes hidden or background system processes",
        "patterns": [
            r"wscript.*//nologo",
            r"cscript.*//nologo",
            r"cmd\.exe\s+/c",
            r"powershell.*-WindowStyle\s+Hidden",
            r"powershell.*-ExecutionPolicy\s+Bypass",
        ]
    }
]


def is_script_file(file_path: Path) -> bool:
    """Check if the file is a script based on extension or text content heuristic."""
    if file_path.suffix.lower() in SCRIPT_EXTENSIONS:
        return True
    
    # Text file header check
    try:
        with open(file_path, "rb") as f:
            header = f.read(512)
            # Shebang check
            if header.startswith(b"#!"):
                return True
            # Plain text heuristic (ASCII/UTF-8 readable without null bytes)
            if b"\x00" not in header:
                text_sample = header.decode("utf-8", errors="ignore").lower()
                if any(kw in text_sample for kw in ["@echo", "powershell", "dim ", "set ", "curl ", "netsh "]):
                    return True
    except Exception:
        pass

    return False


def analyze_script(file_path: Path) -> dict[str, Any]:
    """Analyze a script file against heuristic rules.

    Args:
        file_path: Path to script file.

    Returns:
        Dictionary with script analysis findings and risk score.
    """
    result = {
        "is_script": False,
        "matches": [],
        "risk_score": 0.0,
        "severity": "CLEAN",
        "categories_triggered": [],
        "total_rules_triggered": 0,
    }

    if not is_script_file(file_path):
        return result

    result["is_script"] = True

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
    except Exception as e:
        result["error"] = f"Failed to read script content: {str(e)}"
        return result

    raw_lines = content.splitlines()
    total_weight = 0.0
    categories = set()

    for rule in SCRIPT_RULES:
        rule_matched = False
        matched_lines = []

        for pattern in rule["patterns"]:
            regex = re.compile(pattern, re.IGNORECASE)
            for idx, line in enumerate(raw_lines):
                if regex.search(line):
                    rule_matched = True
                    matched_lines.append({
                        "line_number": idx + 1,
                        "content": line.strip()[:150]
                    })
                    if len(matched_lines) >= 5:
                        break
            if rule_matched:
                break

        if rule_matched:
            total_weight += rule["weight"]
            categories.add(rule["category"])
            result["matches"].append({
                "id": rule["id"],
                "category": rule["category"],
                "severity": rule["severity"],
                "description": rule["description"],
                "weight": rule["weight"],
                "sample_lines": matched_lines,
            })

    result["risk_score"] = round(min(total_weight, 5.0), 1)
    result["categories_triggered"] = sorted(list(categories))
    result["total_rules_triggered"] = len(result["matches"])

    if result["risk_score"] >= 3.5:
        result["severity"] = "CRITICAL"
    elif result["risk_score"] >= 2.5:
        result["severity"] = "HIGH"
    elif result["risk_score"] >= 1.0:
        result["severity"] = "MEDIUM"
    elif result["risk_score"] > 0:
        result["severity"] = "LOW"
    else:
        result["severity"] = "CLEAN"

    return result
