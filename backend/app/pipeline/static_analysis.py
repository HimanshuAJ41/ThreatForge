"""Static analysis pipeline orchestrator."""
from pathlib import Path
from typing import Any

from app.pipeline.pe_parser import parse_pe
from app.pipeline.entropy import analyze_entropy
from app.pipeline.string_extractor import extract_strings
from app.pipeline.yara_scanner import scan_file
from app.pipeline.script_analyzer import analyze_script


def run_static_analysis(file_path: Path, file_id: str, sha256: str) -> dict[str, Any]:
    """Run full static analysis pipeline on a file.

    Args:
        file_path: Path to uploaded file.
        file_id: Internal file ID.
        sha256: SHA256 hash of the file.

    Returns:
        Combined analysis results.
    """
    print(f"[Pipeline] Starting static analysis for {file_id} ({sha256[:16]}...)")

    # Run all analyzers
    pe_result = parse_pe(file_path)
    entropy_result = analyze_entropy(file_path)
    strings_result = extract_strings(file_path)
    yara_result = scan_file(file_path)
    script_result = analyze_script(file_path)

    # Combined result
    result = {
        "file_id": file_id,
        "sha256": sha256,
        "filename": file_path.name,
        "pe": pe_result,
        "entropy": entropy_result,
        "strings": strings_result,
        "yara": yara_result,
        "script_analysis": script_result,
        "summary": {
            "is_pe": bool(pe_result.get("sections")),
            "is_script": script_result.get("is_script", False),
            "script_risk_score": script_result.get("risk_score", 0.0),
            "script_rules_count": script_result.get("total_rules_triggered", 0),
            "suspicious_imports_count": len(pe_result.get("suspicious_imports", [])),
            "yara_matches_count": len(yara_result),
            "entropy_flags": entropy_result.get("flags", []),
            "ipv4_count": len(strings_result["iocs"]["ipv4"]),
            "domain_count": len(strings_result["iocs"]["domains"]),
            "url_count": len(strings_result["iocs"]["urls"]),
            "registry_count": len(strings_result["iocs"]["registry_keys"]),
        }
    }

    print(f"[Pipeline] Static analysis complete: {result['summary']}")
    return result
