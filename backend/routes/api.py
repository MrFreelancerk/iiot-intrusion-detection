"""JSON API for prediction, history, evaluation and live monitoring."""

import csv
import io
import json

import pandas as pd
from flask import Blueprint, Response, current_app, jsonify, request, send_from_directory, session

from backend.database import db
from backend.detection.service import DetectionUnavailable
from backend.routes.auth import login_required

api_bp = Blueprint("api", __name__, url_prefix="/api")

PREVIEW_ROWS = 100


def _parts():
    extension = current_app.extensions["iiot"]
    return extension["settings"], extension["service"], extension["monitor"]


def _csv_response(filename, rows, columns):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return Response(
        buffer.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@api_bp.get("/health")
def health():
    settings, service, monitor = _parts()
    status = service.status()
    return jsonify({
        "ok": True,
        "models_available": status["available"],
        "capture_authorized": settings.capture_authorized,
        "capture_interface": settings.capture_interface or None,
        "monitor_running": monitor.status()["running"],
    })


@api_bp.get("/model/status")
@login_required
def model_status():
    _, service, _ = _parts()
    return jsonify(service.status())


@api_bp.post("/model/reload")
@login_required
def model_reload():
    _, service, _ = _parts()
    service.reload()
    return jsonify(service.status())


@api_bp.get("/dashboard")
@login_required
def dashboard():
    settings, service, monitor = _parts()
    return jsonify({
        "summary": db.summary(settings.database_path),
        "categories": db.category_distribution(settings.database_path),
        "attack_categories": db.category_distribution(settings.database_path, attacks_only=True),
        "recent": db.recent(settings.database_path, 10),
        "recent_suspicious": db.recent_suspicious(settings.database_path),
        "timeline": db.timeline(settings.database_path, 60),
        "activity": db.processing_activity(settings.database_path),
        "monitor": monitor.status(),
        "model": service.status(),
    })


@api_bp.post("/upload")
@login_required
def upload():
    settings, service, _ = _parts()
    uploaded = request.files.get("file")
    if uploaded is None or not uploaded.filename:
        return jsonify({"error": "Choose a CSV file to upload."}), 400
    if not uploaded.filename.lower().endswith(".csv"):
        return jsonify({"error": "Only .csv files are accepted."}), 400

    try:
        frame = _read_csv(uploaded, settings)
        result = service.predict_frame(frame, user_id=session["user_id"], mode="csv",
                                       filename=uploaded.filename)
    except DetectionUnavailable as error:
        return jsonify({"error": str(error)}), 503
    except ValueError as error:
        # Covers missing columns, non-numeric values, an empty file and pandas
        # parser errors (pandas.errors.ParserError is a ValueError subclass).
        return jsonify({"error": str(error)}), 400

    detections = result.pop("detections")
    result["preview"] = detections[:PREVIEW_ROWS]
    result["preview_truncated"] = len(detections) > PREVIEW_ROWS
    result["filename"] = uploaded.filename
    return jsonify(result), 201


def _read_csv(uploaded, settings):
    """Read the upload in bounded chunks and refuse oversized files early."""
    chunks, rows = [], 0
    try:
        reader = pd.read_csv(uploaded.stream, chunksize=5000, low_memory=False)
        for chunk in reader:
            rows += len(chunk)
            if rows > settings.max_upload_rows:
                raise ValueError(
                    f"The file exceeds the {settings.max_upload_rows:,}-row upload limit."
                )
            chunks.append(chunk)
    except UnicodeDecodeError as error:
        raise ValueError(f"The file is not valid UTF-8 text: {error}") from error
    if not chunks:
        raise ValueError("The CSV file is empty.")
    return pd.concat(chunks, ignore_index=True)


@api_bp.get("/batches/<int:batch_id>/predictions.csv")
@login_required
def batch_predictions(batch_id):
    settings, _, _ = _parts()
    rows = db.batch_detections(settings.database_path, batch_id)
    if not rows:
        return jsonify({"error": "No stored predictions for that batch."}), 404
    return _csv_response(f"batch_{batch_id}_predictions.csv", rows,
                         ["id", "detected_at", "traffic_status", "predicted_category",
                          "detection_status", "reconstruction_error", "threshold",
                          "confidence", "source_ip", "destination_ip", "protocol",
                          "inference_ms"])


@api_bp.get("/detections")
@login_required
def detections():
    settings, _, _ = _parts()
    try:
        limit = max(1, min(int(request.args.get("limit", 50)), 500))
        offset = max(int(request.args.get("offset", 0)), 0)
    except ValueError:
        return jsonify({"error": "limit and offset must be integers."}), 400
    category = request.args.get("category") or None
    status = request.args.get("status") or None
    if category and len(category) > 64:
        return jsonify({"error": "Unknown category filter."}), 400
    result = db.query(settings.database_path, category=category, status=status,
                      limit=limit, offset=offset)
    for item in result["items"]:
        item["detail"] = json.loads(item.pop("detail_json"))
    return jsonify(result)


@api_bp.get("/detections/export.csv")
@login_required
def detections_export():
    settings, _, _ = _parts()
    rows = db.all_matching(settings.database_path,
                           category=request.args.get("category") or None,
                           status=request.args.get("status") or None)
    return _csv_response("attack_history.csv", rows,
                         ["id", "detected_at", "traffic_status", "predicted_category",
                          "detection_status", "reconstruction_error", "threshold",
                          "confidence", "source_ip", "destination_ip", "protocol",
                          "inference_ms"])


@api_bp.get("/monitoring/status")
@login_required
def monitoring_status():
    settings, _, monitor = _parts()
    status = monitor.status()
    status["recent"] = db.live_timeline(settings.database_path, 60)
    status["stats"] = db.live_monitor_stats(settings.database_path)
    return jsonify(status)


@api_bp.post("/monitoring/start")
@login_required
def monitoring_start():
    _, _, monitor = _parts()
    payload = request.get_json(silent=True) or {}
    try:
        status = monitor.start(interface=payload.get("interface"),
                               operator_id=session["user_id"])
    except PermissionError as error:
        return jsonify({"error": str(error)}), 403
    except DetectionUnavailable as error:
        return jsonify({"error": str(error)}), 503
    except (ValueError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 400
    return jsonify(status), 202


@api_bp.post("/monitoring/stop")
@login_required
def monitoring_stop():
    _, _, monitor = _parts()
    return jsonify(monitor.stop())


@api_bp.get("/evaluation")
@login_required
def evaluation():
    _, service, _ = _parts()
    return jsonify(service.evaluation())


@api_bp.get("/graphs/<folder>/<path:filename>")
@login_required
def graph(folder, filename):
    settings, _, _ = _parts()
    directories = {"graphs": settings.graph_directory, "dataset": settings.dataset_graph_directory}
    directory = directories.get(folder)
    if directory is None or not (directory / filename).is_file():
        return jsonify({"error": "Graph not found."}), 404
    return send_from_directory(directory, filename)


@api_bp.get("/evaluation/report.csv")
@login_required
def evaluation_report():
    _, service, _ = _parts()
    report = service.evaluation()
    if not report["metrics"]:
        return jsonify({"error": "No evaluation metrics have been generated yet."}), 404
    rows = [{"model": model, "section": section, "metric": metric, "value": value}
            for model, sections in report["metrics"].items()
            for section, metric, value in _flatten(sections)]
    return _csv_response("model_evaluation_report.csv", rows,
                         ["model", "section", "metric", "value"])


def _flatten(node, prefix=""):
    """Yield (section, metric, value) triples from the nested metric JSON."""
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else key
            yield from _flatten(value, path)
    elif isinstance(node, list):
        yield prefix, json.dumps(node), ""
    else:
        section, _, metric = prefix.rpartition(".")
        yield section, metric or prefix, node
