"""Celery worker for async tasks - enhanced with full pipeline."""
import os
import sys
import json
from datetime import datetime
from celery import Celery
from pathlib import Path

# Ensure the app module is in the Python path
sys.path.insert(0, str(Path(__file__).parent))

def make_json_serializable(obj):
    """Recursively convert sets to lists and other non-serializable types to serializable ones."""
    if isinstance(obj, set):
        return list(obj)
    elif isinstance(obj, dict):
        return {key: make_json_serializable(value) for key, value in obj.items()}
    elif isinstance(obj, list):
        return [make_json_serializable(item) for item in obj]
    elif isinstance(obj, tuple):
        return [make_json_serializable(item) for item in obj]
    else:
        return obj

# Celery configuration
CELERY_BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://redis:6379/0")
CELERY_RESULT_BACKEND = os.getenv("CELERY_RESULT_BACKEND", "redis://redis:6379/0")

celery_app = Celery(
    "threatforge",
    broker=CELERY_BROKER_URL,
    backend=CELERY_RESULT_BACKEND,
    include=["celery_worker"],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=3600,
    worker_prefetch_multiplier=1,
)


@celery_app.task(bind=True, max_retries=3)
def analyze_file_task(self, file_id: str, sha256: str, file_path: str):
    """Async task to run full analysis pipeline with enrichment and scoring."""
    from app.pipeline.static_analysis import run_static_analysis
    from app.pipeline.vt_enrichment import enrich_from_vt
    from app.pipeline.abuseipdb import enrich_ips_from_abuseipdb
    from app.pipeline.urlhaus import enrich_from_urlhaus
    from app.pipeline.threat_scorer import calculate_threat_score
    from app.pipeline.ai_report import AIReportGenerator
    from app.pipeline.graph_updater import GraphUpdater
    from app.models.database import get_db_session, init_db
    from app.models.report import Report, IOC
    import asyncio

    # Initialize DB
    init_db()
    db = get_db_session()

    try:
        # 1. Static Analysis
        self.update_state(state="PROGRESS", meta={"stage": "static_analysis", "progress": 10})
        static_result = run_static_analysis(Path(file_path), file_id, sha256)
        
        # Make static_result JSON serializable for database storage
        static_result = make_json_serializable(static_result)

        # 2. Enrichment (run async functions)
        self.update_state(state="PROGRESS", meta={"stage": "enrichment", "progress": 30})

        async def run_enrichment():
            vt_task = enrich_from_vt(static_result)
            abuse_task = enrich_ips_from_abuseipdb(static_result)
            urlhaus_task = enrich_from_urlhaus(static_result)
            vt_result, abuse_result, urlhaus_result = await asyncio.gather(vt_task, abuse_task, urlhaus_task, return_exceptions=True)
            
            # Ensure all results are dicts (handle exceptions)
            if isinstance(vt_result, Exception):
                vt_result = {"hash": None, "ips": {}, "domains": {}, "urls": {}, "summary": {"detection_ratio": 0, "malicious_count": 0, "total_engines": 0}, "error": str(vt_result)}
            if isinstance(abuse_result, Exception):
                abuse_result = {}
            if isinstance(urlhaus_result, Exception):
                urlhaus_result = {"urls": {}, "domains": {}, "payload": None}
            
            return vt_result, abuse_result, urlhaus_result

        vt_result, abuse_result, urlhaus_result = asyncio.run(run_enrichment())

        # 3. Threat Scoring
        self.update_state(state="PROGRESS", meta={"stage": "scoring", "progress": 50})
        threat_score = calculate_threat_score(
            static_result,
            vt_result=vt_result,
            abuseipdb_result=abuse_result,
            urlhaus_result=urlhaus_result,
            yara_result=static_result.get("yara", []),
        )

        # 4. Conditional Sandbox Detonation Stage
        from app.pipeline.sandbox_detonation import detonate_sample
        from app.pipeline.reverse_engineering import automate_re

        self.update_state(state="PROGRESS", meta={"stage": "sandbox", "progress": 65})
        
        score_val = threat_score.get("score", 0.0)
        yara_count = len(static_result.get("yara", []))
        entropy_val = static_result.get("entropy", {}).get("overall_entropy", 0.0)
        is_pe = bool(static_result.get("pe", {}).get("type"))
        script_risk = static_result.get("script_analysis", {}).get("risk_score", 0.0)
        
        # Threat Condition Evaluation:
        should_trigger_sandbox = (score_val >= 3.5) or (yara_count > 0) or (entropy_val >= 7.0) or (is_pe and score_val >= 1.5) or (script_risk >= 1.5)
        
        if should_trigger_sandbox:
            print(f"[Pipeline] High threat condition met for {file_id}. Triggering Sandbox Detonation...")
            sandbox_res = detonate_sample(file_path)
            sandbox_report = {
                "triggered": True,
                "reason": f"Threat threshold met (Score: {score_val}, YARA: {yara_count}, Entropy: {entropy_val:.1f}, ScriptRisk: {script_risk:.1f})",
                "detonation": make_json_serializable(sandbox_res)
            }
        else:
            print(f"[Pipeline] Low threat risk for {file_id}. Skipping Sandbox Detonation to save resources.")
            sandbox_report = {
                "triggered": False,
                "reason": f"Sample below detonation threshold (Score: {score_val})",
                "detonation": None
            }

        # 5. Reverse Engineering Stage
        self.update_state(state="PROGRESS", meta={"stage": "reverse", "progress": 78})
        try:
            re_result = automate_re(file_path)
            re_result = make_json_serializable(re_result)
        except Exception as re_err:
            print(f"[Pipeline] Reverse engineering warning: {re_err}")
            re_result = {"error": str(re_err)}

        # 6. AI Report Generation
        self.update_state(state="PROGRESS", meta={"stage": "ai_report", "progress": 88})
        ai_gen = AIReportGenerator()
        combined_data = {
            **static_result,
            "sha256": sha256,
            "filename": static_result.get("filename", "unknown"),
            "file_size": Path(file_path).stat().st_size,
            "threat_score": threat_score,
            "sandbox_report": sandbox_report,
            "reverse_engineering": re_result,
            "enrichment": {
                "virustotal": vt_result,
                "abuseipdb": abuse_result,
                "urlhaus": urlhaus_result,
            },
        }
        ai_report = ai_gen.generate_report(combined_data)

        # 7. Save to Database
        self.update_state(state="PROGRESS", meta={"stage": "saving", "progress": 92})
        serializable_enrichment = make_json_serializable({
            "virustotal": vt_result, 
            "abuseipdb": abuse_result, 
            "urlhaus": urlhaus_result
        })
        
        # Check if report already exists
        existing_report = db.query(Report).filter(Report.sha256 == sha256, Report.file_id == file_id).first()
        if existing_report:
            existing_report.filename = static_result.get("filename", "unknown")
            existing_report.file_size = Path(file_path).stat().st_size
            existing_report.file_type = static_result.get("pe", {}).get("type", "Unknown")
            existing_report.static_analysis = static_result
            existing_report.enrichment = serializable_enrichment
            existing_report.yara_matches = static_result.get("yara", [])
            existing_report.threat_score = threat_score
            existing_report.reverse_engineering = re_result
            existing_report.sandbox_report = sandbox_report
            existing_report.ai_report = ai_report
            existing_report.score = threat_score["score"]
            existing_report.severity = threat_score["severity"]
            existing_report.updated_at = datetime.utcnow()
            existing_report.completed_at = datetime.utcnow()
            report = existing_report
            db.query(IOC).filter(IOC.report_id == report.id).delete()
        else:
            report = Report(
                file_id=file_id,
                sha256=sha256,
                md5=static_result.get("md5", ""),
                filename=static_result.get("filename", "unknown"),
                file_size=Path(file_path).stat().st_size,
                file_type=static_result.get("pe", {}).get("type", "Unknown"),
                static_analysis=static_result,
                enrichment=serializable_enrichment,
                yara_matches=static_result.get("yara", []),
                threat_score=threat_score,
                reverse_engineering=re_result,
                sandbox_report=sandbox_report,
                ai_report=ai_report,
                score=threat_score["score"],
                severity=threat_score["severity"],
            )
            db.add(report)
        db.flush()

        # Save IOCs
        strings = static_result.get("strings", {}).get("iocs", {})
        for ioc_type, values in strings.items():
            if isinstance(values, list):
                for val in values:
                    ioc = IOC(
                        report_id=report.id,
                        ioc_type=ioc_type,
                        value=val,
                        confidence=0.8,
                        source="static",
                    )
                    db.add(ioc)

        # Add enrichment IOCs
        if vt_result and vt_result.get("ips"):
            for ip, data in vt_result["ips"].items():
                if not data.get("error"):
                    ioc = IOC(report_id=report.id, ioc_type="ipv4", value=ip, confidence=0.9, source="virustotal")
                    db.add(ioc)

        db.commit()

        # 8. Update Neo4j Graph
        self.update_state(state="PROGRESS", meta={"stage": "graph_update", "progress": 96})
        try:
            graph_updater = GraphUpdater()
            graph_updater.upsert_report_iocs({
                **combined_data,
                "file_id": file_id,
                "filename": static_result.get("filename", "unknown"),
            })
        except Exception as graph_err:
            print(f"Failed to update Neo4j graph: {graph_err}")

        result = {
            "file_id": file_id,
            "sha256": sha256,
            "status": "completed",
            "threat_score": make_json_serializable(threat_score),
            "sandbox_report": sandbox_report,
            "reverse_engineering": re_result,
            "report_id": report.id,
        }
        return make_json_serializable(result)

    except Exception as exc:
        from celery.exceptions import Retry
        if isinstance(exc, Retry):
            raise
        db.rollback()
        # Only retry on specific errors if needed, but for now we'll just fail the task
        # to prevent indefinite looping on permanent errors.
        return {
            "file_id": file_id,
            "sha256": sha256,
            "status": "failed",
            "error": str(exc),
        }
    finally:
        db.close()


@celery_app.task
def ping():
    """Health check task."""
    return {"status": "pong"}