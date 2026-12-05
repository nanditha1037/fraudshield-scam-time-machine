"""FraudShield: Scam Time Machine — Flask web application."""

from __future__ import annotations

import os

from flask import Flask, jsonify, render_template, request

from fraudshield.analyzer import analyze_message
from fraudshield.config import get_settings
from fraudshield.features import build_recovery_checklist
from fraudshield.samples import SAMPLE_MESSAGES


def create_app() -> Flask:
    """Create and configure the Flask application."""
    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.path == "/" or request.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
        return response

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/api/health")
    def health():
        settings = get_settings()
        return jsonify(
            {
                "status": "ok",
                "gemini_configured": bool(settings.gemini_api_key),
                "message_stored": False,
            }
        )

    @app.get("/api/samples")
    def samples():
        return jsonify({"samples": SAMPLE_MESSAGES})

    @app.route("/api/recovery", methods=["GET", "POST"])
    def recovery():
        if request.method == "POST":
            payload = request.get_json(silent=True) or {}
            raw_actions = payload.get("actions") or []
        else:
            raw = request.args.get("actions", "")
            raw_actions = [a.strip() for a in raw.split(",") if a.strip()] if raw else []
        allowed = {"clicked", "paid", "shared_otp", "installed_app"}
        actions = [a for a in raw_actions if isinstance(a, str) and a in allowed]
        return jsonify({"recovery_checklist": build_recovery_checklist(None, actions=actions)})

    @app.post("/api/analyze")
    def analyze():
        payload = request.get_json(silent=True) or {}
        message = payload.get("message", "")
        if not isinstance(message, str):
            return jsonify({"error": "Message must be a text string."}), 400

        try:
            result = analyze_message(message)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        resp = jsonify(result)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    return app


app = create_app()


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="127.0.0.1", port=port, debug=False)
