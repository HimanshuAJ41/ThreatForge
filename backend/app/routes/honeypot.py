from flask import Blueprint, request, jsonify
from app.pipeline.honeypot_ingest import ingest_honeypot_data

honeypot_bp = Blueprint('honeypot', __name__)

@honeypot_bp.route('/ingest', methods=['POST'])
def ingest():
    """Ingest honeypot log file."""
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['file']
    # ponytail: simplified - saving to temp then parsing
    temp_path = f"/tmp/{file.filename}"
    file.save(temp_path)

    result = ingest_honeypot_data(temp_path)
    return jsonify(result)
