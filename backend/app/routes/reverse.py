from flask import Blueprint, request, jsonify
from app.pipeline.reverse_engineering import automate_re

reverse_bp = Blueprint('reverse', __name__)

@reverse_bp.route('/analyze-binary', methods=['POST'])
def analyze_binary():
    """Automate reverse engineering for a binary."""
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['file']
    # ponytail: simplified - passing filename
    result = automate_re(file.filename)

    return jsonify(result)
