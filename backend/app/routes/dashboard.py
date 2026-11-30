"""Dashboard statistics endpoints with real data."""
from flask import Blueprint, jsonify, request
from datetime import datetime, timedelta

from app.models.database import get_db_session, init_db
from app.models.report import Report, IOC
from sqlalchemy import func

bp = Blueprint("dashboard", __name__, url_prefix="/api")


@bp.route("/dashboard/stats", methods=["GET"])
def get_stats():
    """Get dashboard statistics from database."""
    init_db()
    db = get_db_session()

    try:
        # Total samples
        total_samples = db.query(func.count(Report.id)).scalar() or 0

        # Samples today
        today = datetime.utcnow().date()
        samples_today = db.query(func.count(Report.id)).filter(
            func.date(Report.created_at) == today
        ).scalar() or 0

        # Active threats (HIGH + CRITICAL)
        active_threats = db.query(func.count(Report.id)).filter(
            Report.severity.in_(["HIGH", "CRITICAL"])
        ).scalar() or 0

        # Total IOCs
        total_iocs = db.query(func.count(IOC.id)).scalar() or 0

        # Threat distribution
        threat_dist = {}
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
            count = db.query(func.count(Report.id)).filter(Report.severity == severity).scalar() or 0
            threat_dist[severity.lower()] = count

        # Recent scans (last 10)
        recent = db.query(Report).order_by(Report.created_at.desc()).limit(10).all()

        return jsonify({
            "samples_today": samples_today,
            "total_samples": total_samples,
            "active_threats": active_threats,
            "total_iocs": total_iocs,
            "threat_distribution": threat_dist,
            "recent_scans": [r.to_dict() for r in recent],
        }), 200
    finally:
        db.close()


@bp.route("/dashboard/recent", methods=["GET"])
def get_recent_scans():
    """Get recent scan results for the dashboard table."""
    init_db()
    db = get_db_session()

    try:
        limit = int(request.args.get("limit", 20))

        reports = db.query(Report).order_by(Report.created_at.desc()).limit(limit).all()

        return jsonify({
            "scans": [{
                "file_id": r.file_id,
                "filename": r.filename,
                "sha256": r.sha256[:16] + "...",
                "score": r.score,
                "severity": r.severity,
                "status": "completed" if r.ai_report else "pending",
                "created_at": r.created_at.isoformat() if r.created_at else None,
            } for r in reports],
        }), 200
    finally:
        db.close()


@bp.route("/dashboard/top_iocs", methods=["GET"])
def get_top_iocs():
    """Get top IOCs by frequency."""
    init_db()
    db = get_db_session()

    try:
        from sqlalchemy import func
        ioc_types = db.query(
            IOC.ioc_type,
            func.count(IOC.id).label("count")
        ).group_by(IOC.ioc_type).all()

        return jsonify({
            "ioc_types": [{"type": t, "count": c} for t, c in ioc_types],
        }), 200
    finally:
        db.close()