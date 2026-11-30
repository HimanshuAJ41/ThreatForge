"""PE file parsing and suspicious import detection."""
import datetime
import struct
from pathlib import Path
from typing import Any

import pefile


# Suspicious Windows API imports commonly used by malware
SUSPICIOUS_IMPORTS = {
    "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "ReadProcessMemory",
    "CryptEncrypt", "CryptDecrypt", "CryptHashData", "CryptGenKey",
    "WinHttpOpen", "WinHttpSendRequest", "InternetOpen", "InternetConnect",
    "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
    "CreateProcess", "CreateProcessA", "CreateProcessW", "WinExec",
    "RegCreateKeyEx", "RegSetValueEx", "RegOpenKeyEx",
    "LoadLibrary", "GetProcAddress", "GetModuleHandle",
    "NtUnmapViewOfSection", "NtAllocateVirtualMemory",
    "URLDownloadToFile", "URLDownloadToFileA",
}


def parse_pe(file_path: Path) -> dict[str, Any]:
    """Parse a PE file and extract metadata, sections, imports, and exports.

    Args:
        file_path: Path to PE file.

    Returns:
        Dictionary with PE analysis results.
    """
    try:
        pe = pefile.PE(str(file_path))
    except pefile.PEFormatError as e:
        # Not a valid PE file - return minimal result
        return {
            "type": "Unknown",
            "is_dll": False,
            "timestamp": None,
            "compiled": "N/A",
            "sections": [],
            "imports": [],
            "suspicious_imports": [],
            "exports": [],
            "entry_point": 0,
            "image_base": "0x0",
            "error": f"Not a valid PE file: {str(e)}",
        }

    result = {
        "type": "PE32" if pe.FILE_HEADER.Machine == 0x14C else "PE32+",
        "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
        "timestamp": None,
        "compiled": None,
        "sections": [],
        "imports": [],
        "suspicious_imports": [],
        "exports": [],
        "entry_point": pe.OPTIONAL_HEADER.AddressOfEntryPoint,
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
    }

    # Compile timestamp
    try:
        ts = pe.FILE_HEADER.TimeDateStamp
        result["timestamp"] = ts
        result["compiled"] = datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, ValueError):
        result["timestamp"] = None
        result["compiled"] = "N/A"

    # Sections
    for section in pe.sections:
        name = section.Name.decode("utf-8", errors="replace").rstrip("\x00")
        result["sections"].append({
            "name": name,
            "virtual_address": hex(section.VirtualAddress),
            "virtual_size": section.Misc_VirtualSize,
            "raw_size": section.SizeOfRawData,
            "entropy": section.get_entropy(),
        })

    # Imports
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode("utf-8", errors="replace") if entry.dll else ""
            for imp in entry.imports:
                func_name = imp.name.decode("utf-8", errors="replace") if imp.name else f"ord_{imp.ordinal}"
                imp_info = {"dll": dll_name, "function": func_name, "address": hex(imp.address)}
                result["imports"].append(imp_info)
                if func_name in SUSPICIOUS_IMPORTS:
                    result["suspicious_imports"].append(imp_info)

    # exports if available  
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            exp_name = exp.name.decode("utf-8", errors="replace") if exp.name else f"ord_{exp.ordinal}"
            result["exports"].append(exp_name)

    pe.close()
    return result
