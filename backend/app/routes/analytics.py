from flask import Blueprint, request, jsonify
from app.pipeline.campaign_correlation import correlate_campaigns
from app.models.database import get_db_session
from app.models.report import Report

analytics_bp = Blueprint('analytics', __name__, url_prefix='/api/analytics')

@analytics_bp.route('/correlate', methods=['GET', 'POST'])
def correlate():
    """Correlate samples into campaigns."""
    data = request.get_json(silent=True) or {}
    samples = data.get('samples', [])

    if not samples:
        db = get_db_session()
        try:
            reports = db.query(Report).all()
            samples = [r.to_dict() for r in reports]
        finally:
            db.close()

    result = correlate_campaigns(samples)
    return jsonify(result)
