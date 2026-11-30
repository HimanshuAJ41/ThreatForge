"""File upload endpoint."""
import os
from pathlib import Path
from flask import Blueprint, request, jsonify, current_app

from app.utils.file_validator import validate_upload, ValidationError
from app.utils.hasher import compute_hashes, generate_file_id
from config import get_settings

bp = Blueprint("upload", __name__, url_prefix="/api")


def get_file_size(file_storage) -> int:
    """Get file size from FileStorage, handling missing content_length."""
    # Try content_length attribute first (Flask 2.x+)
    if hasattr(file_storage, 'content_length') and file_storage.content_length:
        return file_storage.content_length
    
    # Fallback: seek to end to get size
    file_storage.stream.seek(0, os.SEEK_END)
    size = file_storage.stream.tell()
    file_storage.stream.seek(0)
    return size


@bp.route("/upload", methods=["POST"])
def upload_file():
    """Handle file upload, validate, hash, and store."""
    settings = get_settings()

    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    # Validate
    try:
        validate_upload(file.filename, get_file_size(file))
    except ValidationError as e:
        return jsonify({"error": str(e)}), 400

    # Create file-specific directory
    file_id = generate_file_id()
    save_dir = settings.UPLOAD_DIR / file_id
    save_dir.mkdir(parents=True, exist_ok=True)

    # Save file to disk first to avoid stream seek/exhaustion issues
    save_path = save_dir / file.filename
    file.stream.seek(0)
    file.save(str(save_path))

    # Compute hashes from the saved file
    with open(save_path, "rb") as f:
        sha256, md5 = compute_hashes(f)

    # Trigger async analysis task
    from celery_worker import analyze_file_task
    task = analyze_file_task.delay(file_id, sha256, str(save_path))

    return jsonify({
        "file_id": file_id,
        "sha256": sha256,
        "md5": md5,
        "filename": file.filename,
        "task_id": task.id,
        "status": "queued",
    }), 201


@bp.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint."""
    return jsonify({"status": "healthy", "service": "threatforge"}), 200
