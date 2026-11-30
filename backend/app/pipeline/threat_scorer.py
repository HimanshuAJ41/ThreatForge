"""Threat scoring engine - calculates 0-10 threat score from analysis results."""
from typing import Any


def calculate_threat_score(static_result: dict[str, Any],
                            vt_result: dict[str, Any] | None = None,
                            abuseipdb_result: dict[str, Any] | None = None,
                            urlhaus_result: dict[str, Any] | None = None,
                            yara_result: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Calculate threat score (0-10) and severity from all analysis results.

    Args:
        static_result: Output from static_analysis.py
        vt_result: VirusTotal enrichment results
        abuseipdb_result: AbuseIPDB enrichment results
        urlhaus_result: URLhaus enrichment results
        yara_result: YARA scan matches

    Returns:
        Dictionary with score, severity, and breakdown.
    """
    score = 0.0
    breakdown = {}

    # 1. YARA matches (max +3.0)
    yara_matches = yara_result or static_result.get("yara", [])
    if yara_matches:
        yara_score = min(len(yara_matches) * 0.5, 3.0)
        score += yara_score
        breakdown["yara_matches"] = {"score": yara_score, "count": len(yara_matches)}

    # 2. VirusTotal detection ratio (max +2.5)
    vt_ratio = 0.0
    if vt_result and "summary" in vt_result:
        vt_ratio = vt_result["summary"].get("detection_ratio", 0)
    elif vt_result and "hash" in vt_result and vt_result["hash"]:
        hash_data = vt_result["hash"].get("data", {}).get("attributes", {})
        stats = hash_data.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        total = sum(stats.values()) if stats else 1
        vt_ratio = malicious / total

    if vt_ratio > 0.5:
        vt_score = 2.5
    elif vt_ratio > 0.2:
        vt_score = 1.5
    elif vt_ratio > 0:
        vt_score = 0.5
    else:
        vt_score = 0.0
    score += vt_score
    breakdown["virustotal"] = {"score": vt_score, "detection_ratio": vt_ratio}

    # 3. Entropy / packing (max +1.5)
    entropy_data = static_result.get("entropy", {})
    max_entropy = entropy_data.get("overall_entropy", 0)
    if max_entropy > 7.0:
        entropy_score = 1.5
    elif max_entropy > 6.5:
        entropy_score = 1.0
    else:
        entropy_score = 0.0
    score += entropy_score
    breakdown["entropy"] = {"score": entropy_score, "max_entropy": max_entropy}

    # 4. Suspicious imports (max +1.0)
    suspicious_imports = static_result.get("pe", {}).get("suspicious_imports", [])
    if suspicious_imports:
        import_score = min(len(suspicious_imports) * 0.15, 1.0)
        score += import_score
        breakdown["suspicious_imports"] = {"score": import_score, "count": len(suspicious_imports)}

    # 5. AbuseIPDB scores (max +2.0)
    abuseipdb_max = 0
    if abuseipdb_result:
        # Handle both dict and set cases
        if isinstance(abuseipdb_result, dict):
            for ip, data in abuseipdb_result.items():
                confidence = data.get("abuse_confidence", 0) if isinstance(data, dict) else 0
                if confidence > abuseipdb_max:
                    abuseipdb_max = confidence
        elif isinstance(abuseipdb_result, (set, list)):
            # If it's a set/list of IPs without confidence data, use default
            abuseipdb_max = 0

    if abuseipdb_max >= 80:
        abuse_score = 2.0
    elif abuseipdb_max >= 50:
        abuse_score = 1.0
    elif abuseipdb_max > 0:
        abuse_score = 0.5
    else:
        abuse_score = 0.0
    score += abuse_score
    breakdown["abuseipdb"] = {"score": abuse_score, "max_confidence": abuseipdb_max}

    # 6. URLhaus malicious (max +1.5)
    urlhaus_malicious = False
    if urlhaus_result and isinstance(urlhaus_result, dict):
        for url, data in urlhaus_result.get("urls", {}).items():
            if isinstance(data, dict) and data.get("query_status") == "ok" and data.get("malicious", False):
                urlhaus_malicious = True
                break
        for domain, data in urlhaus_result.get("domains", {}).items():
            if isinstance(data, dict) and data.get("query_status") == "ok" and data.get("malicious", False):
                urlhaus_malicious = True
                break

    urlhaus_score = 1.5 if urlhaus_malicious else 0.0
    score += urlhaus_score
    breakdown["urlhaus"] = {"score": urlhaus_score, "malicious_found": urlhaus_malicious}

    # 7. Bonus: packed + VT flagged (max +0.5)
    packed = entropy_data.get("flags", [])
    packed_flag = any("PACKED" in f for f in packed)
    vt_flagged = vt_ratio > 0
    bonus = 0.5 if packed_flag and vt_flagged else 0.0
    score += bonus
    breakdown["packed_vt_bonus"] = {"score": bonus, "packed": packed_flag, "vt_flagged": vt_flagged}

    # 8. Script Heuristics (max +4.0)
    script_analysis = static_result.get("script_analysis", {})
    script_risk = script_analysis.get("risk_score", 0.0)
    if script_risk > 0:
        script_score = min(script_risk, 4.0)
        score += script_score
        breakdown["script_heuristics"] = {
            "score": script_score,
            "rules_count": script_analysis.get("total_rules_triggered", 0),
            "severity": script_analysis.get("severity", "CLEAN"),
            "categories": script_analysis.get("categories_triggered", []),
        }

    # Clamp score to 10
    score = min(score, 10.0)

    # Determine severity
    if score >= 9.0:
        severity = "CRITICAL"
        severity_color = "#ff3b3b"
    elif score >= 7.0:
        severity = "HIGH"
        severity_color = "#ff8c00"
    elif score >= 4.0:
        severity = "MEDIUM"
        severity_color = "#ffcc00"
    else:
        severity = "LOW"
        severity_color = "#00ff88"

    return {
        "score": round(score, 1),
        "severity": severity,
        "severity_color": severity_color,
        "breakdown": breakdown,
    }