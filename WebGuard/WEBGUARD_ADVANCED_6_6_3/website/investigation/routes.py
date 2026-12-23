# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Flask routes for the Investigation Engine. Registered once from server.py; everything lives under /api/investigation/."""
import threading

from flask import Response, jsonify, request

from . import store
from .core import Context, TargetError, REGISTRY, investigate, list_modules, parse_target
from .m10_reports import FORMATS

_SLOTS = threading.BoundedSemaphore(2)       # at most two investigations at once


def register_routes(app, db_path, make_context):
    """db_path: () -> path of the shared history DB. make_context: () -> a fresh Context wired to WebGuard's bridges."""

    @app.get("/api/investigation/modules")
    def inv_modules():
        return jsonify(modules=list_modules(), note="Active modules contact the target and need authorisation; all others use public third-party data only.")

    @app.post("/api/investigation/run")
    def inv_run():
        body = request.get_json(silent=True) or {}
        try:
            target = parse_target(body.get("target"))
        except TargetError as exc:
            return jsonify(error=str(exc)), 400
        wanted = body.get("modules")
        if wanted is not None:
            if not isinstance(wanted, list) or not all(isinstance(m, str) for m in wanted) or not wanted:
                return jsonify(error="modules must be a non-empty list of module ids."), 400
            unknown = [m for m in wanted if m not in REGISTRY or m == "reports"]
            if unknown:
                return jsonify(error="Unknown module(s): " + ", ".join(unknown[:5])), 400
            wanted = set(wanted)
        if not _SLOTS.acquire(blocking=False):
            return jsonify(error="Two investigations are already running. Try again shortly."), 429
        try:
            case = investigate(target, make_context(), wanted, authorized=body.get("authorized") is True)
        finally:
            _SLOTS.release()
        return jsonify(store.save_case(db_path(), case))

    @app.get("/api/investigation/cases")
    def inv_cases():
        return jsonify(cases=store.list_cases(db_path()))

    @app.get("/api/investigation/cases/<case_id>")
    def inv_case(case_id):
        case = store.get_case(db_path(), case_id)
        return (jsonify(case), 200) if case else (jsonify(error="Case not found."), 404)

    @app.delete("/api/investigation/cases/<case_id>")
    def inv_case_delete(case_id):
        return (jsonify(deleted=True), 200) if store.delete_case(db_path(), case_id) else (jsonify(error="Case not found."), 404)

    @app.get("/api/investigation/cases/<case_id>/report")
    def inv_report(case_id):
        fmt = request.args.get("format", "html")
        if fmt not in FORMATS:
            return jsonify(error="format must be one of: " + ", ".join(sorted(FORMATS))), 400
        case = store.get_case(db_path(), case_id)
        if not case:
            return jsonify(error="Case not found."), 404
        render, mime = FORMATS[fmt]
        resp = Response(render(case), mimetype=mime.split(";")[0], headers={"Content-Disposition": f'inline; filename="webguard-{case_id}.{fmt}"',
                                                                            "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
        resp.headers["Content-Type"] = mime
        return resp
