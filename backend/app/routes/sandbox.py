from flask import Blueprint, request, jsonify
import time
import random

sandbox_bp = Blueprint('sandbox', __name__, url_prefix="/api/sandbox")

@sandbox_bp.route('/detonate', methods=['POST'])
def detonate():
    """Trigger sandbox detonation for an uploaded file."""
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['file']
    
    # Simulate processing delay
    time.sleep(2)
    
    # Mock sandbox result since Cuckoo is not running
    result = {
        "score": random.randint(4, 9),
        "process_tree": {
            "process_name": file.filename,
            "pid": 4124,
            "children": [
                {"process_name": "cmd.exe", "pid": 4128, "command_line": "cmd.exe /c start"},
                {"process_name": "powershell.exe", "pid": 5012, "command_line": "powershell -enc JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAEkATwAuAE0AZQBtAG8AcgB5AFMAdAByAGUAYQBtACgAWwBDAG8AbgB2AGUAcgB0AF0AOgA6AEYAcgBvAG0AQgBhAHMAZQA2ADQAUwB0AHIAaQBuAGcAKAAiAEgA..."}
            ]
        },
        "network": [
            {"protocol": "TCP", "dest_ip": "203.0.113.42", "dest_port": 443},
            {"protocol": "DNS", "query": "evil-c2.com", "resolved_ip": "203.0.113.42"}
        ],
        "registry": [
            {"action": "create", "key": "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Malware"}
        ]
    }

    return jsonify(result)
