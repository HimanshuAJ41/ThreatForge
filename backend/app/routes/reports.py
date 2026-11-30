"""Report retrieval endpoints with database storage."""
from flask import Blueprint, jsonify, request

from app.models.database import get_db_session
from app.models.report import Report

bp = Blueprint("reports", __name__, url_prefix="/api")


@bp.route("/report/<file_id>", methods=["GET"])
def get_report(file_id: str):
    """Get full analysis report for a file."""
    db = get_db_session()

    try:
        report = db.query(Report).filter(Report.file_id == file_id).first()
        if not report:
            return jsonify({"error": "Report not found"}), 404

        return jsonify(report.to_dict()), 200
    finally:
        db.close()


@bp.route("/reports", methods=["GET"])
def list_reports():
    """List all analysis reports with pagination."""
    db = get_db_session()

    try:
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 20))

        query = db.query(Report).order_by(Report.created_at.desc())
        total = query.count()
        reports = query.offset((page - 1) * per_page).limit(per_page).all()

        return jsonify({
            "reports": [r.to_dict() for r in reports],
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total": total,
                "pages": (total + per_page - 1) // per_page,
            },
        }), 200
    finally:
        db.close()


@bp.route("/report/<file_id>/iocs", methods=["GET"])
def get_report_iocs(file_id: str):
    """Get all IOCs for a specific report."""
    db = get_db_session()

    try:
        report = db.query(Report).filter(Report.file_id == file_id).first()
        if not report:
            return jsonify({"error": "Report not found"}), 404

        return jsonify({
            "file_id": file_id,
            "iocs": [ioc.to_dict() for ioc in report.iocs],
        }), 200
    finally:
        db.close()