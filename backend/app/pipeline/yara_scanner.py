"""YARA rule compilation and scanning."""
import os
import shutil
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

import yara


class YARAScanner:
    """YARA rule scanner with multi-source public rule and bundle support."""

    # Curated public YARA rule sources categorized by threat type
    PUBLIC_RULE_SOURCES = [
        # YARA-Rules official repo - malware & threat categories
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/malware/COBALT_STRIKE.yar", "malware_cobalt_strike.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/malware/RANSOMWARE.yar", "malware_ransomware.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/network/C2.yar", "network_c2.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/malware/GENERIC_MALWARE.yar", "generic_malware.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/malware/EMOTET.yar", "malware_emotet.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/malware/TRICKBOT.yar", "malware_trickbot.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/malware/QUAKBOT.yar", "malware_qakbot.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/cve_rules/CVE_RULES.yar", "cve_rules.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/exploit_kits/EXPLOIT_KITS.yar", "exploit_kits.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/packers/PACKERS.yar", "packers.yar"),
        ("https://raw.githubusercontent.com/YARA-Rules/rules/master/webshells/WEBSHELLS.yar", "webshells_yara_rules.yar"),
        # NSA Webshell Detection Rules
        ("https://raw.githubusercontent.com/nsacyber/Mitigating-Web-Shells/master/core.webshell_detection.yara", "webshell_nsa_core.yara"),
        ("https://raw.githubusercontent.com/nsacyber/Mitigating-Web-Shells/master/extended.webshell_detection.yara", "webshell_nsa_extended.yara"),
        # Phishing Kit Rules (t4d)
        ("https://raw.githubusercontent.com/t4d/PhishingKit-Yara-Rules/master/PK_O365_venza.yar", "phishing_o365_venza.yar"),
        ("https://raw.githubusercontent.com/t4d/PhishingKit-Yara-Rules/master/PK_CA_ch1.yar", "phishing_ca_ch1.yar"),
        ("https://raw.githubusercontent.com/t4d/PhishingKit-Yara-Rules/master/PK_ING_DE.yar", "phishing_ing_de.yar"),
        # Google Cloud Threat Intelligence (GCTI)
        ("https://raw.githubusercontent.com/chronicle/GCTI/main/YARA/CobaltStrike/CobaltStrike_Stager.yar", "gcti_cobalt_strike.yar"),
        # Trellix ATR / McAfee Threat Research
        ("https://raw.githubusercontent.com/advanced-threat-research/Yara-Rules/master/APT/APT_MiniASP_pdb.yar", "apt_miniasp_pdb.yar"),
    ]

    def __init__(self, rules_dir: Path | None = None):
        """Initialize scanner and compile rules.

        Args:
            rules_dir: Directory containing .yar/.yara files.
        """
        self.rules_dir = rules_dir or Path(__file__).parent.parent.parent / "yara_rules"
        self.compiled_rules: yara.Rules | None = None
        self._compile_rules()

    def _fetch_public_rules(self) -> list[Path]:
        """Fetch public YARA rules from categorized repositories.

        Returns:
            List of downloaded rule file paths.
        """
        downloaded = []
        self.rules_dir.mkdir(parents=True, exist_ok=True)

        for url, filename in self.PUBLIC_RULE_SOURCES:
            dest = self.rules_dir / filename
            if not dest.exists():
                try:
                    urllib.request.urlretrieve(url, dest)
                    downloaded.append(dest)
                except Exception as e:
                    print(f"[YARA] Failed to fetch {url}: {e}")

        return downloaded

    def fetch_bundle_zip(self, bundle_url: str, extract_folder_name: str = "bundle") -> Path | None:
        """Download and safely extract a YARA rule ZIP archive (e.g. YARA Forge core bundle).

        Args:
            bundle_url: Direct URL to the zip archive.
            extract_folder_name: Subfolder in rules_dir where archive contents will be stored.

        Returns:
            Path to the extraction directory or None if failed.
        """
        target_dir = self.rules_dir / extract_folder_name
        target_dir.mkdir(parents=True, exist_ok=True)
        zip_temp_path = self.rules_dir / f"{extract_folder_name}_temp.zip"

        try:
            print(f"[YARA] Downloading bundle zip from {bundle_url}...")
            urllib.request.urlretrieve(bundle_url, zip_temp_path)

            with zipfile.ZipFile(zip_temp_path, 'r') as zip_ref:
                for member in zip_ref.infolist():
                    # Security check: Prevent Zip Slip path traversal
                    extracted_path = (target_dir / member.filename).resolve()
                    if not str(extracted_path).startswith(str(target_dir.resolve())):
                        print(f"[YARA] Security Warning: Blocked unsafe zip path {member.filename}")
                        continue
                    zip_ref.extract(member, target_dir)

            print(f"[YARA] Extracted bundle to {target_dir}")
            return target_dir
        except Exception as e:
            print(f"[YARA] Failed to fetch/extract bundle {bundle_url}: {e}")
            return None
        finally:
            if zip_temp_path.exists():
                try:
                    os.remove(zip_temp_path)
                except OSError:
                    pass

    def _compile_rules(self) -> None:
        """Compile all .yar/.yara files in rules directory recursively with fault isolation."""
        # Fetch public rules if directory has no .yar/.yara files
        rule_candidates = list(self.rules_dir.rglob("*.yar")) + list(self.rules_dir.rglob("*.yara"))
        if not rule_candidates:
            self._fetch_public_rules()
            rule_candidates = list(self.rules_dir.rglob("*.yar")) + list(self.rules_dir.rglob("*.yara"))

        if not rule_candidates:
            print("[YARA] No rule files found!")
            return

        # Perform per-file trial compilation to isolate invalid/incompatible rules
        valid_rule_files = {}
        for index, rule_file in enumerate(rule_candidates):
            # Generate unique namespace key from path relative to rules_dir
            try:
                rel_path = rule_file.relative_to(self.rules_dir)
                namespace_key = str(rel_path.with_suffix('')).replace(os.sep, "_").replace("/", "_")
            except ValueError:
                namespace_key = f"rule_{index}_{rule_file.stem}"

            # Trial compile single file
            try:
                yara.compile(filepath=str(rule_file))
                valid_rule_files[namespace_key] = str(rule_file)
            except yara.Error as e:
                print(f"[YARA] Warning: Skipping invalid/incompatible rule file {rule_file.name}: {e}")

        if not valid_rule_files:
            print("[YARA] No valid rule files remained after trial compilation!")
            self.compiled_rules = None
            return

        try:
            self.compiled_rules = yara.compile(filepaths=valid_rule_files)
            print(f"[YARA] Successfully compiled {len(valid_rule_files)} valid rule files (out of {len(rule_candidates)} candidates)")
        except yara.Error as e:
            print(f"[YARA] Batch compilation error: {e}")
            self.compiled_rules = None

    def scan(self, file_path: Path) -> list[dict[str, Any]]:
        """Scan a file against compiled YARA rules.

        Args:
            file_path: Path to file to scan.

        Returns:
            List of match dictionaries with rule metadata.
        """
        if not self.compiled_rules:
            return []

        try:
            matches = self.compiled_rules.match(str(file_path))
        except yara.Error as e:
            print(f"[YARA] Scan error: {e}")
            return []

        results = []
        for match in matches:
            meta = dict(match.meta) if match.meta else {}
            results.append({
                "rule_name": match.rule,
                "namespace": match.namespace,
                "tags": list(match.tags) if match.tags else [],
                "meta": meta,
                "strings": [
                    {
                        "identifier": s[1],
                        "instances": [{"offset": s[0], "matched_data": s[2].hex() if isinstance(s[2], bytes) else ""}]
                    }
                    for s in match.strings
                ],
                "confidence": meta.get("confidence", 0.5) if meta else 0.5,
            })
        return results


# Global scanner instance
_scanner: YARAScanner | None = None


def get_scanner(rules_dir: Path | None = None) -> YARAScanner:
    """Get or create global YARA scanner instance."""
    global _scanner
    if _scanner is None:
        _scanner = YARAScanner(rules_dir)
    return _scanner


def scan_file(file_path: Path, rules_dir: Path | None = None) -> list[dict[str, Any]]:
    """Convenience function to scan a file."""
    return get_scanner(rules_dir).scan(file_path)

