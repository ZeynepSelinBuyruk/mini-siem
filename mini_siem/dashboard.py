"""Uyarıları tarayıcıda gösteren küçük Flask paneli."""

from collections import Counter

from flask import Flask, Response, render_template, request

from .models import SEVERITIES, Alert, Event
from .report import LABELS, summarize, to_json


def create_app(events: list[Event], alerts: list[Alert]) -> Flask:
    app = Flask(__name__)
    # Başka bir sitenin, alan adını 127.0.0.1'e yönlendirip paneli okumasını
    # (DNS rebinding) engeller.
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
    summary = summarize(events, alerts)
    top_ips = Counter(alert.ip for alert in alerts).most_common(5)

    @app.after_request
    def security_headers(response: Response) -> Response:
        # Loglardaki metni saldırgan yazar. Jinja onu zaten kaçışlar (escape);
        # CSP de bir şey gözden kaçarsa script çalışmasını engeller.
        response.headers["Content-Security-Policy"] = "default-src 'none'; style-src 'self'; img-src 'self'"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/")
    def index() -> str:
        selected = request.args.get("severity")
        if selected not in SEVERITIES:
            selected = None
        return render_template(
            "index.html",
            alerts=[a for a in alerts if selected in (None, a.severity)],
            summary=summary,
            top_ips=top_ips,
            labels=LABELS,
            selected=selected,
        )

    @app.get("/api/alerts")
    def api_alerts() -> Response:
        return Response(to_json(events, alerts), mimetype="application/json")

    return app
