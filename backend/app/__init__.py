"""ThreatForge Flask app factory."""
from flask import Flask
from flask_cors import CORS

from config import get_settings
from app.models.database import init_db


def create_app() -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    settings = get_settings()

    app.config["SECRET_KEY"] = settings.FLASK_SECRET_KEY
    app.config["DEBUG"] = settings.FLASK_DEBUG

    CORS(app, resources={r"/*": {"origins": "*"}}, allow_headers="*", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])

    # Initialize database
    with app.app_context():
        init_db()

    from app.routes import upload, analysis, reports, graph, soar, misp, dashboard, sandbox, forensics, reverse, honeypot, analytics

    app.register_blueprint(upload.bp)
    app.register_blueprint(analysis.bp)
    app.register_blueprint(reports.bp)
    app.register_blueprint(graph.bp)
    app.register_blueprint(soar.soar_bp)
    app.register_blueprint(misp.bp)
    app.register_blueprint(dashboard.bp)
    app.register_blueprint(sandbox.sandbox_bp)
    app.register_blueprint(forensics.forensics_bp)
    app.register_blueprint(reverse.reverse_bp)
    app.register_blueprint(honeypot.honeypot_bp)
    app.register_blueprint(analytics.analytics_bp)

    return app