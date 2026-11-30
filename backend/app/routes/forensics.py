from flask import Blueprint, request, jsonify
from app.pipeline.memory_forensics import analyze_memory_dump

forensics_bp = Blueprint('forensics', __name__)

@forensics_bp.route('/analyze-dump', methods=['POST'])
def analyze_dump():
    """Analyze a RAM dump file."""
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['file']
    # ponytail: simplified - passing filename
    result = analyze_memory_dump(file.filename)

    return jsonify(result)
