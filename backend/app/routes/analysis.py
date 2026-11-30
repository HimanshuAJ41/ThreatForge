"""Analysis endpoints - full pipeline with enrichment and scoring."""
from flask import Blueprint, jsonify

from app.models.database import get_db_session, init_db
from app.models.report import Report
from app.pipeline.static_analysis import run_static_analysis
from app.pipeline.vt_enrichment import enrich_from_vt
from app.pipeline.abuseipdb import enrich_ips_from_abuseipdb
from app.pipeline.urlhaus import enrich_from_urlhaus
from app.pipeline.threat_scorer import calculate_threat_score
from app.pipeline.ai_report import AIReportGenerator
from config import get_settings
import asyncio

bp = Blueprint("analysis", __name__, url_prefix="/api")


@bp.route("/analyze/<file_id>", methods=["POST"])
def start_analysis(file_id: str):
    """Start full analysis pipeline for uploaded file."""
    init_db()
    db = get_db_session()

    try:
        # Check if already analyzed
        report = db.query(Report).filter(Report.file_id == file_id).first()
        if report:
            return jsonify({
                "file_id": file_id,
                "sha256": report.sha256,
                "status": "completed",
                "result": {
                    "static_analysis": report.static_analysis,
                    "enrichment": report.enrichment,
                    "yara_matches": report.yara_matches,
                    "threat_score": report.threat_score,
                    "ai_report": report.ai_report,
                },
            }), 200

        # Find file in uploads - use file_id to locate the correct directory
        settings = get_settings()
        upload_dir = settings.UPLOAD_DIR
        file_path = None
        sha256 = None

        # Look for the specific file_id directory
        file_dir = upload_dir / file_id
        if file_dir.is_dir():
            for f in file_dir.iterdir():
                if f.is_file():
                    file_path = f
                    from app.utils.hasher import compute_hashes
                    with open(file_path, "rb") as fp:
                        sha256, _ = compute_hashes(fp)
                    break

        if not file_path or not sha256:
            return jsonify({"error": "File not found"}), 404

        # Trigger async analysis via Celery
        from celery_worker import analyze_file_task
        task = analyze_file_task.delay(file_id, sha256, str(file_path))

        return jsonify({
            "file_id": file_id,
            "sha256": sha256,
            "status": "queued",
            "task_id": task.id,
        }), 202

    finally:
        db.close()


@bp.route("/status/<task_id>", methods=["GET"])
def get_status(task_id: str):
    """Get Celery task status with progress."""
    from celery_worker import celery_app

    task = celery_app.AsyncResult(task_id)
    
    # Handle non-serializable task.info (e.g., exceptions)
    progress = None
    if isinstance(task.info, dict):
        progress = task.info
    elif task.info and not task.ready():
        progress = {"stage": str(task.info), "progress": 0}
    
    result = None
    if task.ready() and task.result:
        if isinstance(task.result, dict):
            result = task.result
        else:
            result = {"error": str(task.result)}

    return jsonify({
        "task_id": task_id,
        "state": task.state,
        "result": result,
        "progress": progress,
    }), 200


@bp.route("/analyze/sync/<file_id>", methods=["POST"])
def analyze_sync(file_id: str):
    """Run analysis synchronously (for testing without Celery)."""
    init_db()
    db = get_db_session()

    try:
        settings = get_settings()
        upload_dir = settings.UPLOAD_DIR
        file_path = None
        sha256 = None

        # Look for the specific file_id directory
        file_dir = upload_dir / file_id
        if file_dir.is_dir():
            for f in file_dir.iterdir():
                if f.is_file():
                    file_path = f
                    from app.utils.hasher import compute_hashes
                    with open(file_path, "rb") as fp:
                        sha256, _ = compute_hashes(fp)
                    break

        if not file_path or not sha256:
            return jsonify({"error": "File not found"}), 404

        # Run full pipeline
        static_result = run_static_analysis(file_path, file_id, sha256)

        # Enrichment
        async def run_enrichment():
            vt_task = enrich_from_vt(static_result)
            abuse_task = enrich_ips_from_abuseipdb(static_result)
            urlhaus_task = enrich_from_urlhaus(static_result)
            return await asyncio.gather(vt_task, abuse_task, urlhaus_task)

        vt_result, abuse_result, urlhaus_result = asyncio.run(run_enrichment())

        # Scoring
        threat_score = calculate_threat_score(
            static_result,
            vt_result=vt_result,
            abuseipdb_result=abuse_result,
            urlhaus_result=urlhaus_result,
            yara_result=static_result.get("yara", []),
        )

        # AI Report
        ai_gen = AIReportGenerator()
        combined_data = {
            **static_result,
            "sha256": sha256,
            "filename": static_result.get("filename", "unknown"),
            "file_size": file_path.stat().st_size,
            "threat_score": threat_score,
            "enrichment": {
                "virustotal": vt_result,
                "abuseipdb": abuse_result,
                "urlhaus": urlhaus_result,
            },
        }
        ai_report = ai_gen.generate_report(combined_data)

        # Save to DB
        report = Report(
            file_id=file_id,
            sha256=sha256,
            md5=static_result.get("md5", ""),
            filename=static_result.get("filename", "unknown"),
            file_size=file_path.stat().st_size,
            file_type=static_result.get("pe", {}).get("type", "Unknown"),
            static_analysis=static_result,
            enrichment={"virustotal": vt_result, "abuseipdb": abuse_result, "urlhaus": urlhaus_result},
            yara_matches=static_result.get("yara", []),
            threat_score=threat_score,
            ai_report=ai_report,
            score=threat_score["score"],
            severity=threat_score["severity"],
        )
        db.add(report)
        db.commit()

        return jsonify({
            "file_id": file_id,
            "sha256": sha256,
            "status": "completed",
            "threat_score": threat_score,
            "ai_report": ai_report,
        }), 200

    finally:
        db.close()