"""Uyarıları tarayıcıda gösteren küçük Flask paneli."""

from collections import Counter
from collections.abc import Callable

from flask import Flask, Response, render_template, request

from .models import SEVERITIES, Alert, Event
from .report import LABELS, summarize, to_csv, to_json
from .timeline import build_timeline


def create_app(report: Callable[[], tuple[list[Event], list[Alert]]], live: bool = False) -> Flask:
    """`report` her istekte çağrılır ve o anki olaylarla uyarıları döndürür.

    `live` açıksa sayfa kendini düzenli olarak yeniler.
    """
    app = Flask(__name__)
    # Başka bir sitenin, alan adını 127.0.0.1'e yönlendirip paneli okumasını
    # (DNS rebinding) engeller.
    app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]
    policy = "default-src 'none'; style-src 'self'; img-src 'self'"
    if live:
        policy += "; script-src 'self'"  # Yalnızca static/live.js; sayfa içi script yine engellenir.

    @app.after_request
    def security_headers(response: Response) -> Response:
        # Loglardaki metni saldırgan yazar. Jinja onu zaten kaçışlar (escape);
        # CSP de bir şey gözden kaçarsa script çalışmasını engeller.
        response.headers["Content-Security-Policy"] = policy
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.get("/")
    def index() -> str:
        selected = request.args.get("severity")
        if selected not in SEVERITIES:
            selected = None
        events, alerts = report()
        ip = request.args.get("ip")
        if ip not in {address for alert in alerts for address in alert.ips}:
            ip = None
        of_ip = [a for a in alerts if ip is None or ip in a.ips]
        shown = [a for a in of_ip if selected in (None, a.severity)]
        return render_template(
            "index.html",
            alerts=shown,
            timeline=build_timeline(shown),
            overview=summarize(events, alerts),
            summary=summarize(events, of_ip),  # Kutulardaki sayılar seçilen IP'ye uyar.
            top_ips=Counter(ip for alert in alerts for ip in alert.ips).most_common(5),
            labels=LABELS,
            selected=selected,
            ip=ip,
            live=live,
        )

    @app.get("/api/alerts")
    def api_alerts() -> Response:
        return Response(to_json(*report()), mimetype="application/json")

    @app.get("/api/alerts.csv")
    def api_alerts_csv() -> Response:
        # utf-8-sig: Excel'in Türkçe karakterleri doğru açması için.
        return Response(
            to_csv(report()[1]).encode("utf-8-sig"),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment; filename=uyarilar.csv"},
        )

    return app
