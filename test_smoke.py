#!/usr/bin/env python3
"""Smoke tests for ThreatForge pipeline components."""
import sys
import os
import tempfile
from pathlib import Path

# Add backend to path
sys.path.insert(0, str(Path(__file__).parent / "backend"))

def test_imports():
    """Test all core modules can be imported."""
    print("Testing imports...")
    
    from app.utils.file_validator import validate_upload, ValidationError
    from app.utils.hasher import compute_hashes, generate_file_id
    from app.pipeline.pe_parser import parse_pe, SUSPICIOUS_IMPORTS
    from app.pipeline.entropy import calculate_entropy, analyze_entropy
    from app.pipeline.string_extractor import extract_strings
    from app.pipeline.yara_scanner import YARAScanner, scan_file
    from app.pipeline.static_analysis import run_static_analysis
    from app.pipeline.threat_scorer import calculate_threat_score
    from app.pipeline.ai_report import AIReportGenerator, generate_ai_report
    from app.models.report import Report, IOC, Base
    from app.models.database import init_db, get_db_session
    
    print("  ✓ All imports successful")
    return True

def test_file_validator():
    """Test file validation."""
    print("Testing file validator...")
    
    from app.utils.file_validator import validate_upload, ValidationError
    
    # Valid file
    validate_upload("test.exe", 1024 * 1024)  # 1MB
    
    # Invalid extension
    try:
        validate_upload("test.txt", 1024)
        assert False, "Should have raised ValidationError"
    except ValidationError:
        pass
    
    # Too large
    try:
        validate_upload("test.exe", 100 * 1024 * 1024)  # 100MB
        assert False, "Should have raised ValidationError"
    except ValidationError:
        pass
    
    print("  ✓ File validator works")
    return True

def test_hasher():
    """Test hash computation."""
    print("Testing hasher...")
    
    from app.utils.hasher import compute_hashes, generate_file_id
    
    test_data = b"Hello, ThreatForge!"
    import io
    stream = io.BytesIO(test_data)
    sha256, md5 = compute_hashes(stream)
    
    assert len(sha256) == 64
    assert len(md5) == 32
    
    file_id = generate_file_id()
    assert len(file_id) == 8
    
    print("  ✓ Hasher works")
    return True

def test_string_extractor():
    """Test string extraction."""
    print("Testing string extractor...")
    
    from app.pipeline.string_extractor import extract_strings
    
    # Create test binary with known strings
    test_content = b"""
    This is a test binary with IOCs:
    http://evil-c2.com/payload
    192.168.1.100
    malicious-domain.com
    HKEY_CURRENT_USER\Software\Run
    SGVsbG8gV29ybGQ=  # base64 for "Hello World"
    """
    
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(test_content)
        f.flush()
        result = extract_strings(Path(f.name))
    
    os.unlink(f.name)
    
    assert result["total_strings"] > 0
    assert "192.168.1.100" in result["iocs"]["ipv4"]
    assert "malicious-domain.com" in result["iocs"]["domains"]
    assert "http://evil-c2.com/payload" in result["iocs"]["urls"]
    assert len(result["iocs"]["registry_keys"]) > 0
    
    print("  ✓ String extractor works")
    return True

def test_threat_scorer():
    """Test threat scoring."""
    print("Testing threat scorer...")
    
    from app.pipeline.threat_scorer import calculate_threat_score
    
    # Mock static result
    static_result = {
        "pe": {"suspicious_imports": [{"dll": "KERNEL32.DLL", "function": "VirtualAlloc"}]},
        "entropy": {"overall_entropy": 7.5, "flags": ["PACKED"]},
        "yara": [{"rule_name": "TEST_RULE", "confidence": 0.9}],
        "strings": {"iocs": {"ipv4": ["1.2.3.4"], "domains": ["evil.com"], "urls": []}},
    }
    
    # Test with no enrichment
    score = calculate_threat_score(static_result)
    assert 0 <= score["score"] <= 10
    assert score["severity"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    
    # Test with enrichment
    vt_result = {"summary": {"detection_ratio": 0.8}}
    abuse_result = {"1.2.3.4": {"abuse_confidence": 90}}
    urlhaus_result = {"urls": {}, "domains": {}}
    
    score = calculate_threat_score(static_result, vt_result, abuse_result, urlhaus_result)
    assert score["score"] > 5  # Should be high with all indicators
    
    print(f"  ✓ Threat scorer works (score: {score['score']}, severity: {score['severity']})")
    return True

def test_ai_report():
    """Test AI report generation (fallback mode)."""
    print("Testing AI report generator...")
    
    from app.pipeline.ai_report import AIReportGenerator
    
    generator = AIReportGenerator(api_key=None)  # No API key = fallback
    test_data = {
        "sha256": "a1b2c3d4e5f6",
        "filename": "test.exe",
        "file_size": 1024,
        "static_analysis": {
            "pe": {"type": "PE32+", "compiled": "2023-01-01", "suspicious_imports": []},
            "entropy": {"overall_entropy": 5.0, "flags": []},
            "yara": [],
            "strings": {"iocs": {"ipv4": [], "domains": [], "urls": [], "registry_keys": []}},
        },
        "threat_score": {"score": 2.0, "severity": "LOW", "breakdown": {}},
    }
    
    report = generator.generate_report(test_data)
    assert "Threat Analysis Report" in report
    assert "Executive Summary" in report
    assert "Key Findings" in report
    assert "Recommended Actions" in report
    
    print("  ✓ AI report generator works (fallback mode)")
    return True

def test_database():
    """Test database models."""
    print("Testing database...")
    
    from app.models.database import init_db, get_db_session
    from app.models.report import Report, IOC
    
    # Use in-memory SQLite for testing
    import tempfile
    db_fd, db_path = tempfile.mkstemp(suffix='.db')
    os.close(db_fd)
    
    try:
        # Override engine for test
        from sqlalchemy import create_engine
        from sqlalchemy.orm import sessionmaker
        from app.models.report import Base
        
        engine = create_engine(f"sqlite:///{db_path}")
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine)
        session = Session()
        
        # Create test report
        report = Report(
            file_id="test123",
            sha256="a" * 64,
            md5="b" * 32,
            filename="test.exe",
            file_size=1024,
            file_type="PE32+",
            score=5.0,
            severity="MEDIUM",
        )
        session.add(report)
        session.flush()
        
        # Add IOC
        ioc = IOC(report_id=report.id, ioc_type="ipv4", value="1.2.3.4", confidence=0.9, source="static")
        session.add(ioc)
        session.commit()
        
        # Query back
        found = session.query(Report).filter(Report.file_id == "test123").first()
        assert found is not None
        assert len(found.iocs) == 1
        
        session.close()
        print("  ✓ Database works")
    finally:
        os.unlink(db_path)
    
    return True

def test_yara_scanner():
    """Test YARA scanner compilation, fault isolation, and scanning."""
    print("Testing YARA scanner...")
    
    from app.pipeline.yara_scanner import YARAScanner
    import tempfile
    import shutil
    
    temp_dir = Path(tempfile.mkdtemp())
    try:
        # Create a valid rule file
        valid_rule = temp_dir / "valid_test.yar"
        valid_rule.write_text("""
rule Test_Malware_Signature {
    strings:
        $s1 = "THREATFORGE_TEST_PAYLOAD"
    condition:
        $s1
}
""")
        # Create an invalid rule file (syntax error)
        invalid_rule = temp_dir / "invalid_test.yar"
        invalid_rule.write_text("rule Broken_Rule { condition: invalid_syntax_here!!! }")

        scanner = YARAScanner(rules_dir=temp_dir)
        assert scanner.compiled_rules is not None

        # Test scanning against a sample matching file
        sample_file = temp_dir / "sample.exe"
        sample_file.write_bytes(b"Header... THREATFORGE_TEST_PAYLOAD ...Footer")

        matches = scanner.scan(sample_file)
        assert len(matches) == 1
        assert matches[0]["rule_name"] == "Test_Malware_Signature"

        print("  ✓ YARA scanner fault isolation & scanning works")
        return True
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

def run_all_tests():
    """Run all smoke tests."""
    print("=" * 60)
    print("THREATFORGE SMOKE TESTS")
    print("=" * 60)
    
    tests = [
        test_imports,
        test_file_validator,
        test_hasher,
        test_string_extractor,
        test_threat_scorer,
        test_ai_report,
        test_database,
        test_yara_scanner,
    ]
    
    passed = 0
    failed = 0
    
    for test in tests:
        try:
            test()
            passed += 1
        except Exception as e:
            print(f"  ✗ FAILED: {e}")
            failed += 1
    
    print("=" * 60)
    print(f"Results: {passed} passed, {failed} failed")
    print("=" * 60)
    
    return failed == 0

if __name__ == "__main__":
    success = run_all_tests()
    sys.exit(0 if success else 1)