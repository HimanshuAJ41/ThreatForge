"""AI report generation using multi-provider strategy (Groq, Anthropic)."""
import os
import json
import requests
from abc import ABC, abstractmethod
from typing import Any
from config import get_settings

class ReportProvider(ABC):
    """Base class for AI report providers."""

    @abstractmethod
    def generate(self, prompt: str) -> str:
        """Generate report text from a prompt."""
        pass

class GroqProvider(ReportProvider):
    """Groq (Llama-3.1-70b) implementation."""

    def __init__(self, api_key: str):
        self.api_key = api_key
        self.api_url = "https://api.groq.com/openai/v1/chat/completions"

    def generate(self, prompt: str) -> str:
        # Support NVIDIA API keys disguised as Groq keys in .env
        if self.api_key.startswith("nvapi-"):
            self.api_url = "https://integrate.api.nvidia.com/v1/chat/completions"
            model_name = "meta/llama-3.1-8b-instruct"  # Use faster 8B model to prevent timeouts
        else:
            self.api_url = "https://api.groq.com/openai/v1/chat/completions"
            model_name = "llama-3.1-70b-versatile"

        resp = requests.post(
            self.api_url,
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json={
                "model": model_name,
                "messages": [
                    {
                        "role": "system",
                        "content": "You are a senior malware analyst. Write professional, actionable threat intelligence reports."
                    },
                    {"role": "user", "content": prompt}
                ],
                "max_tokens": 1500, # slightly lower max tokens for speed
                "temperature": 0.3,
            },
            timeout=120, # Increased timeout
        )
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]["content"]

class AnthropicProvider(ReportProvider):
    """Anthropic (Claude 3.5 Sonnet) implementation."""

    def __init__(self, api_key: str):
        self.api_key = api_key
        self.api_url = "https://api.anthropic.com/v1/messages"

    def generate(self, prompt: str) -> str:
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
            "content-type": "application/json",
        }
        payload = {
            "model": "claude-3-5-sonnet-20240620",
            "max_tokens": 2000,
            "temperature": 0.3,
            "system": "You are a senior malware analyst. Write professional, actionable threat intelligence reports.",
            "messages": [
                {"role": "user", "content": prompt}
            ],
        }
        resp = requests.post(self.api_url, headers=headers, json=payload, timeout=60)
        resp.raise_for_status()
        data = resp.json()
        return data["content"][0]["text"]

class AIReportGenerator:
    """Generates professional malware analysis reports using configured provider."""

    def __init__(self, provider_override: str | None = None):
        settings = get_settings()
        self.provider_type = provider_override or settings.AI_PROVIDER

        if self.provider_type == "anthropic":
            self.provider = AnthropicProvider(settings.ANTHROPIC_API_KEY) if settings.ANTHROPIC_API_KEY else None
        elif self.provider_type == "groq":
            self.provider = GroqProvider(settings.GROQ_API_KEY) if settings.GROQ_API_KEY else None
        else:
            self.provider = None

    def generate_report(self, analysis_data: dict[str, Any]) -> str:
        """Generate a professional threat report from analysis data."""
        if not self.provider:
            return self._generate_fallback_report(analysis_data)

        prompt = self._build_prompt(analysis_data)

        try:
            return self.provider.generate(prompt)
        except Exception as e:
            return f"[AI Report Generation Failed: {e}]\n\n{self._generate_fallback_report(analysis_data)}"

    def _build_prompt(self, data: dict[str, Any]) -> str:
        """Build structured prompt for AI providers."""
        # Note: data structure is expected to be combined_data from celery_worker or analysis_sync
        # It might be nested under 'static_analysis' if passed from certain routes
        static = data.get("static_analysis", data)
        pe = static.get("pe", {})
        entropy = static.get("entropy", {})
        strings = static.get("strings", {})
        yara = static.get("yara", [])
        score = data.get("threat_score", {})

        ioc_summary = {
            "ipv4_count": len(strings.get("iocs", {}).get("ipv4", [])),
            "domain_count": len(strings.get("iocs", {}).get("domains", [])),
            "url_count": len(strings.get("iocs", {}).get("urls", [])),
            "registry_count": len(strings.get("iocs", {}).get("registry_keys", [])),
        }

        suspicious_imports = pe.get("suspicious_imports", [])[:10]
        imports_str = ", ".join([f"{i['dll']}!{i['function']}" for i in suspicious_imports]) if suspicious_imports else "None"

        newline = chr(10)
        yara_str = newline.join([f"  - {m['rule_name']} (confidence: {m.get('confidence', 0.5)})" for m in yara[:5]]) or "  None"

        return f"""
You are a senior malware analyst. Write a professional threat intelligence report based on the following analysis data.

FILE INFORMATION:
- SHA256: {data.get('sha256', 'N/A')}
- Filename: {data.get('filename', 'N/A')}
- File Type: {pe.get('type', 'Unknown')}
- Size: {data.get('file_size', 'N/A')} bytes
- Compile Time: {pe.get('compiled', 'Unknown')}

THREAT SCORE: {score.get('score', 'N/A')}/10 ({score.get('severity', 'UNKNOWN')})

STATIC ANALYSIS:
- Suspicious Imports: {imports_str}
- Max Section Entropy: {entropy.get('overall_entropy', 'N/A')}
- Entropy Flags: {', '.join(entropy.get('flags', [])) or 'None'}
- YARA Matches: {len(yara)} rules matched
{yara_str}

EXTRACTED IOCs:
- IPv4 Addresses: {ioc_summary['ipv4_count']}
- Domains: {ioc_summary['domain_count']}
- URLs: {ioc_summary['url_count']}
- Registry Keys: {ioc_summary['registry_count']}

TOP IOCs:
IPs: {', '.join(strings.get('iocs', {}).get('ipv4', [])[:5]) or 'None'}
Domains: {', '.join(strings.get('iocs', {}).get('domains', [])[:5]) or 'None'}
URLs: {', '.join(strings.get('iocs', {}).get('urls', [])[:5]) or 'None'}

WRITE A REPORT WITH THESE SECTIONS:
1. EXECUTIVE SUMMARY (3-4 sentences, high-level assessment)
2. KEY FINDINGS (bullet points, technical details)
3. INDICATORS OF COMPROMISE (table-ready summary)
4. MITRE ATT&CK TECHNIQUES (inferred from behavior)
5. RECOMMENDED ACTIONS (prioritized, actionable)

Be concise, professional, and actionable. Use markdown formatting.
"""

    def _generate_fallback_report(self, data: dict[str, Any]) -> str:
        """Generate basic report when AI is unavailable."""
        static = data.get("static_analysis", data)
        score = data.get("threat_score", {})
        pe = static.get("pe", {})
        entropy = static.get("entropy", {})
        yara = static.get("yara", [])
        strings = static.get("strings", {})

        return f"""# Threat Analysis Report

## Executive Summary
File **{data.get('filename', 'Unknown')}** (SHA256: {data.get('sha256', 'N/A')[:16]}...) has been analyzed with a threat score of **{score.get('score', 'N/A')}/10 ({score.get('severity', 'UNKNOWN')})**. {"This sample exhibits malicious characteristics and warrants immediate investigation." if score.get('score', 0) >= 4 else "This sample appears to have low malicious indicators but should be monitored."}

## Key Findings
- **File Type**: {pe.get('type', 'Unknown')} {'(DLL)' if pe.get('is_dll') else '(EXE)'}
- **Compile Timestamp**: {pe.get('compiled', 'Unknown')}
- **Max Entropy**: {entropy.get('overall_entropy', 'N/A')} {'(PACKED)' if any('PACKED' in f for f in entropy.get('flags', [])) else ''}
- **YARA Matches**: {len(yara)} rule(s) matched
- **Suspicious Imports**: {len(pe.get('suspicious_imports', []))} detected

## Indicators of Compromise
| Type | Count | Top Values |
|------|-------|------------|
| IPv4 | {len(strings.get('iocs', {}).get('ipv4', []))} | {', '.join(strings.get('iocs', {}).get('ipv4', [])[:3]) or 'None'} |
| Domains | {len(strings.get('iocs', {}).get('domains', []))} | {', '.join(strings.get('iocs', {}).get('domains', [])[:3]) or 'None'} |
| URLs | {len(strings.get('iocs', {}).get('urls', []))} | {', '.join(strings.get('iocs', {}).get('urls', [])[:3]) or 'None'} |
| Registry | {len(strings.get('iocs', {}).get('registry_keys', []))} | {', '.join(strings.get('iocs', {}).get('registry_keys', [])[:3]) or 'None'} |

## MITRE ATT&CK Techniques (Inferred)
- T1059: Command and Scripting Interpreter (if PowerShell/cmd strings found)
- T1105: Ingress Tool Transfer (if download URLs found)
- T1027: Obfuscated/Stored Files (if packed/high entropy)
- T1071: Application Layer Protocol (if C2 domains found)

## Recommended Actions
1. **Block** all extracted IPs and domains at network perimeter
2. **Scan** environment for file hash {data.get('sha256', 'N/A')[:16]}...
3. **Investigate** any hosts communicating with extracted C2 infrastructure
4. **Update** YARA rules with matched signatures
5. **Share** IOCs with threat intelligence platform (MISP)

---
*Report generated by ThreatForge AI Analyst (fallback mode)*
"""

def generate_ai_report(analysis_data: dict[str, Any]) -> str:
    """Convenience function to generate AI report."""
    generator = AIReportGenerator()
    return generator.generate_report(analysis_data)
