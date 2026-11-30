from flask import Blueprint, request, jsonify
from app.pipeline.soar_automation import trigger_soar_response

soar_bp = Blueprint('soar', __name__)

@soar_bp.route('/trigger', methods=['POST'])
def trigger():
    """Trigger automated SOAR response for an IOC."""
    data = request.json
    ioc = data.get('ioc')
    threat_type = data.get('threat_type', 'generic')

    if not ioc:
        return jsonify({"error": "IOC is required"}), 400

    result = trigger_soar_response(ioc, threat_type)
    return jsonify(result)
