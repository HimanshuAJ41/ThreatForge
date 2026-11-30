#!/usr/bin/env python3
"""Development runner for ThreatForge backend."""
import os
import sys
from pathlib import Path

# Add backend to path
backend_dir = Path(__file__).parent / "backend"
sys.path.insert(0, str(backend_dir))

# Load .env
from dotenv import load_dotenv
load_dotenv(Path(__file__).parent / ".env")

from app import create_app
from app.models.database import init_db

app = create_app()

if __name__ == "__main__":
    with app.app_context():
        init_db()
    print("Starting ThreatForge backend on http://localhost:5000")
    app.run(host="0.0.0.0", port=5000, debug=True)