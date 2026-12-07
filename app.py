from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from config import Config
from database.models import db
from routes.auth import auth_bp
from routes.image_scan import image_scan_bp
from routes.dockerfile_scan import dockerfile_scan_bp
from routes.risk_assessment import risk_bp
from routes.dashboard import dashboard_bp


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config.setdefault("PERMANENT_SESSION_LIFETIME", 60 * 60 * 8)
    if test_config:
        app.config.update(test_config)

    db.init_app(app)
    app.register_blueprint(auth_bp)
    app.register_blueprint(image_scan_bp)
    app.register_blueprint(dockerfile_scan_bp)
    app.register_blueprint(risk_bp)
    app.register_blueprint(dashboard_bp)

    Path(app.instance_path).mkdir(parents=True, exist_ok=True)
    Path(app.config["UPLOAD_FOLDER"]).mkdir(parents=True, exist_ok=True)
    Path(app.config["SCAN_RESULTS_FOLDER"]).mkdir(parents=True, exist_ok=True)

    with app.app_context():
        db.create_all()

    @app.before_request
    def require_login():
        if request.endpoint == "static" or request.path in ("/", "/login", "/signup", "/api/health"):
            return None
        if not session.get("user_id"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required. Please log in."}), 401
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))

    @app.route("/")
    def home():
        if session.get("user_id"):
            return redirect(url_for("dashboard_page"))
        return render_template("home.html")

    @app.route("/dashboard")
    def dashboard_page():
        return render_template("dashboard.html")

    @app.route("/scan")
    def scan_page():
        return render_template("scan.html")

    @app.route("/findings")
    def findings_page():
        return render_template("findings.html")

    @app.route("/history")
    def history_page():
        return render_template("history.html")

    @app.route("/finding/<int:finding_id>")
    def finding_details_page(finding_id):
        return render_template("finding_details.html", finding_id=finding_id)

    @app.route("/api/health")
    def health():
        return jsonify({"status": "healthy", "database": "connected"})

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=True)
