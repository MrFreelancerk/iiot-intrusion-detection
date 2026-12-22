"""JSON API for prediction, history, evaluation and live monitoring."""

import csv
import io
import json
import logging
from datetime import datetime, timedelta, timezone

import pandas as pd
from flask import Blueprint, Response, current_app, jsonify, request, send_from_directory, session

from backend.config import DISPLAY_TIMEZONE
from backend.database import db
from backend.detection.addresses import describe_addresses, local_broadcasts, public_hostnames
from backend.detection.confirmation import RULE as CONFIRMATION_RULE
from backend.detection.device_stats import is_local_address
from backend.detection.live_monitor import list_interfaces, selectable_interfaces
from backend.detection.service import DetectionUnavailable
from backend.routes.auth import login_required

api_bp = Blueprint("api", __name__, url_prefix="/api")
audit_log = logging.getLogger("iiot.audit")

PREVIEW_ROWS = 100
# Time ranges offered by the dashboard's period selector (None is all time).
DASHBOARD_RANGES = {"1h": timedelta(hours=1), "24h": timedelta(hours=24), "7d": timedelta(days=7),
                    "30d": timedelta(days=30), "all": None}
# Bucket width of the activity chart for each period. All time chooses one
# from the span of the stored records (db.ACTIVITY_BUCKET_SECONDS).
ACTIVITY_BUCKET_SECONDS = {"1h": 300, "24h": 3600, "7d": 21600, "30d": 86400}
# Time ranges of the monitoring page: (length, bucket width in seconds). Each range has
# about 30 bars; the counts, the verdict donut and the KPIs cover the same range.
MONITORING_RANGES = {
    "15m": (timedelta(minutes=15), 30),
    "1h": (timedelta(hours=1), 120),
    "24h": (timedelta(hours=24), 3600),
    "7d": (timedelta(days=7), 21600),
    "30d": (timedelta(days=30), 86400),
}
# The monitoring page shows the results of one source at a time: a real network, or the
# test environment (simulated devices on loopback).
MONITORING_SOURCES = ("network", "simulated")


def _parts():
    extension = current_app.extensions["iiot"]
    return extension["settings"], extension["service"], extension["monitor"]


def _csv_response(filename, rows, columns):
    rows = [{**row, "detected_at": _display_time(row.get("detected_at"))} for row in rows]
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return Response(
        buffer.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


def _display_time(value):
    """Show a stored UTC timestamp in IST, keeping the offset so it stays unambiguous."""
    if not value:
        return value
    try:
        stamp = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return value
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=timezone.utc)
    return stamp.astimezone(DISPLAY_TIMEZONE).isoformat(timespec="seconds")


@api_bp.get("/health")
def health():
    settings, service, monitor = _parts()
    status = service.status()
    signed_in = bool(session.get("user_id"))
    return jsonify({
        "ok": True,
        "models_available": status["available"],
        "registration_open": settings.allow_registration,
        "capture_authorized": settings.capture_authorized,
        # The interface name describes the host network; show it to signed-in users only.
        "capture_interface": (settings.capture_interface or None) if signed_in else None,
        "monitor_running": monitor.status()["running"],
        "simulator_enabled": settings.simulator_enabled,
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
    status = service.status()
    audit_log.info("Model reload by %r: available=%s", session.get("username"), status["available"])
    return jsonify(status)


def _dashboard_data(path, source="all", period="all", since=None, user_id=None):
    """Everything on the dashboard that depends only on stored detections.

    `source` and `since` are the dashboard's scope: every figure below covers the
    same records. `recent` ignores them because it feeds the new-anomaly alert.
    `user_id` is the signed-in account: every figure covers its own records only.
    """
    scope = {"source": source, "since": since, "user_id": user_id}
    # There is no device registry: a device is a local-network address that sent or
    # received analyzed traffic. Internet hosts and broadcast addresses are not devices.
    broadcasts = local_broadcasts()
    devices = [row for row in db.device_addresses(path, **scope)
               if is_local_address(row["address"], broadcasts)]
    # Addresses seen in flagged records (attacks and unclassified anomalies).
    affected = [row for row in db.flagged_records_by_address(path, **scope)
                if is_local_address(row["address"], broadcasts)]
    # One pass over the address pairs serves the devices and the conversations.
    pairs = db.pair_outcomes(path, **scope)
    device_rows = [row for row in db.device_outcomes(path, pairs=pairs, **scope)
                   if is_local_address(row["address"], broadcasts)]
    events = db.attack_events(path, **scope)
    return {
        "summary": db.summary(path, **scope),
        "categories": db.category_distribution(path, **scope),
        "outcomes_by_source": db.outcomes_by_source(path, **scope),
        "attack_confidence_tiers": db.attack_confidence_tiers(path, **scope),
        # Panels that have content with and without attacks: every record by verdict and
        # protocol, the conversations (or uploaded files) the records came from, and (below)
        # how far the records were from the limit that judged them.
        "verdict_protocol_matrix": db.verdict_protocol_matrix(path, **scope),
        "conversations": db.conversation_outcomes(pairs, limit=None),
        "uploads": db.upload_outcomes(path, limit=None, **scope),
        "attack_category_breakdown": db.attack_category_breakdown(path, **scope),
        "error_ratio_buckets": db.error_ratio_buckets(path, **scope),
        "recent": db.recent(path, 10, user_id=user_id),
        "recent_suspicious": db.recent_suspicious(path, **scope),
        "activity": db.processing_activity(path, source=source, since=since, user_id=user_id,
                                           bucket_seconds=ACTIVITY_BUCKET_SECONDS.get(period)),
        "kpis": {
            "devices": len(devices),
            "attack_source_devices": sum(row["attack_source"] for row in devices),
            "affected_device_count": len(affected),
            # Top addresses for the "most affected devices" chart; the count above
            # covers every affected device, not only these.
            "affected_devices": affected[:10],
            "device_outcomes": device_rows[:10],
            "records_by_source": db.records_by_source(path, since=since, user_id=user_id),
            "attack_events": sum(row["count"] for row in events),
            "attack_events_by_type": events,
            "attack_event_gap_seconds": db.ATTACK_EVENT_GAP_SECONDS,
        },
    }


@api_bp.get("/dashboard")
@login_required
def dashboard():
    settings, service, monitor = _parts()
    source = request.args.get("source", "all")
    period = request.args.get("range", "all")
    if source not in db.SOURCE_BATCHES or period not in DASHBOARD_RANGES:
        return jsonify({"error": "Unknown dashboard source or time range."}), 400
    connection_outcome = request.args.get("connection_outcome", "all")
    connection_order = request.args.get("connection_order", "volume")
    if connection_outcome not in ("all", "attack", "unclassified", "normal") or connection_order not in ("volume", "attacks", "attack_share"):
        return jsonify({"error": "Unknown connection filter or sort order."}), 400
    try:
        connection_page = max(1, int(request.args.get("connection_page", 1)))
        connection_size = max(1, min(100, int(request.args.get("connection_size", 6))))
    except ValueError:
        return jsonify({"error": "Connection page and size must be integers."}), 400
    # A range starts on a whole minute, so polls within the same minute share one
    # cached result while the stored data is unchanged.
    since = None
    if DASHBOARD_RANGES[period]:
        since = datetime.now(timezone.utc).replace(second=0, microsecond=0) - DASHBOARD_RANGES[period]
    user_id = session["user_id"]
    stored = service.cached(("dashboard", user_id, source, since),
                            lambda: _dashboard_data(settings.database_path, source, period, since, user_id))
    # What the addresses on the page are ("this computer", "router", "internet host"). It
    # depends on the network this computer is on now, so it is not part of the cached figures.
    connection_table = db.connection_listing(stored["conversations"], stored["uploads"],
                                             connection_outcome, connection_order, connection_page, connection_size)
    # Preserve the existing six-row summaries for earlier clients. Only the requested
    # page of the full cached listing is sent over the network.
    conversations = {**stored["conversations"], "items": stored["conversations"]["items"][:6]}
    uploads = {**stored["uploads"], "items": stored["uploads"]["items"][:6]}
    shown = {row["address"] for row in stored["kpis"]["device_outcomes"]}
    for row in conversations["items"] + connection_table["items"]:
        if row.get("kind") != "file":
            shown.update((row["source_ip"], row["destination_ip"]))
    return jsonify({
        **stored,
        "conversations": conversations,
        "uploads": uploads,
        "connection_table": connection_table,
        "addresses": describe_addresses(shown, local_broadcasts(), _simulated_device_names()),
        "scope": {"source": source, "range": period, "since": since.isoformat() if since else None},
        "monitor": monitor.view(user_id),
        "model": service.status(),
    })


def _simulated_device_names():
    """Names of the simulated devices by address, for records of the test environment."""
    try:
        from simulator.network import DEVICES
    except Exception:  # the simulator package is optional
        return {}
    return {device["address"]: device["name"] for device in DEVICES}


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
        # Only the preview rows are kept in memory; every row is stored in SQLite.
        result = service.predict_frame(frame, user_id=session["user_id"], mode="csv",
                                       filename=uploaded.filename,
                                       keep_detections=PREVIEW_ROWS)
    except DetectionUnavailable as error:
        return jsonify({"error": str(error)}), 503
    except ValueError as error:
        # Covers missing columns, non-numeric values, an empty file and pandas
        # parser errors (pandas.errors.ParserError is a ValueError subclass).
        return jsonify({"error": str(error)}), 400

    audit_log.info("Upload by %r: %r, %d rows, %d attacks (batch %d, %.0f ms)",
                   session.get("username"), uploaded.filename, result["rows"],
                   result["attacks"], result["batch_id"], result["duration_ms"])
    result["preview"] = result.pop("detections")
    result["preview_truncated"] = result["rows"] > PREVIEW_ROWS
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
    # Another account's batch answers exactly like a batch that does not exist.
    if db.batch_owner(settings.database_path, batch_id) != session["user_id"]:
        return jsonify({"error": "No stored predictions for that batch."}), 404
    rows = db.batch_detections(settings.database_path, batch_id)
    if not rows:
        return jsonify({"error": "No stored predictions for that batch."}), 404
    return _csv_response(f"batch_{batch_id}_predictions.csv", rows,
                         ["id", "detected_at", "traffic_status", "predicted_category",
                          "detection_status", "reconstruction_error", "threshold",
                          "confidence", "source_ip", "destination_ip", "protocol",
                          "inference_ms"])


def _history_scope_filters():
    score_band = request.args.get("score_band") or None
    source = request.args.get("source", "all")
    since = request.args.get("since") or None
    if score_band and score_band not in db.ERROR_RATIO_BANDS:
        raise ValueError("Unknown score band.")
    if source not in db.SOURCE_BATCHES:
        raise ValueError("Unknown data source.")
    if since:
        try:
            since = datetime.fromisoformat(since)
        except ValueError as error:
            raise ValueError("Invalid start time.") from error
        if since.tzinfo is None:
            raise ValueError("Start time must include a time zone.")
    return {"score_band": score_band, "source": source, "since": since}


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
    try:
        filters = _history_scope_filters()
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    result = db.query(settings.database_path, category=category, status=status,
                      limit=limit, offset=offset, user_id=session["user_id"], **filters)
    for item in result["items"]:
        item["detail"] = json.loads(item.pop("detail_json"))
    return jsonify(result)


@api_bp.get("/detections/export.csv")
@login_required
def detections_export():
    settings, _, _ = _parts()
    try:
        filters = _history_scope_filters()
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    rows = db.all_matching(settings.database_path,
                           category=request.args.get("category") or None,
                           status=request.args.get("status") or None,
                           user_id=session["user_id"], **filters)
    return _csv_response("attack_history.csv", rows,
                         ["id", "detected_at", "traffic_status", "predicted_category",
                          "detection_status", "reconstruction_error", "threshold",
                          "confidence", "source_ip", "destination_ip", "protocol",
                          "inference_ms", "judged_while_learning"])


@api_bp.get("/monitoring/status")
@login_required
def monitoring_status():
    settings, service, monitor = _parts()
    user_id = session["user_id"]
    period = request.args.get("range", "15m")
    if period not in MONITORING_RANGES:
        return jsonify({"error": "Unknown monitoring time range."}), 400
    length, bucket_seconds = MONITORING_RANGES[period]
    # The first bucket starts on the IST clock, so a poll within the same bucket reuses the result.
    since = db.bucket_start(datetime.now(timezone.utc) - length, bucket_seconds)
    requested = request.args.get("source") or None
    if requested not in (None, *MONITORING_SOURCES):
        return jsonify({"error": "Unknown monitoring source."}), 400
    # The capture as this account may see it: another account's capture is only "in use".
    status = monitor.view(user_id)
    # The results of one source at a time, so a simulated attack of the test environment
    # is never counted on a real network: the source of this account's running capture,
    # else the one asked for, else that of its last capture.
    if status["running"] and status["owned"] and status.get("origin") in MONITORING_SOURCES:
        shown = status["origin"]
    else:
        shown = requested or (status.get("origin") if status.get("origin") in MONITORING_SOURCES else "network")
    status.update(service.cached(("live", user_id, period, since, shown), lambda: {
        "recent": db.live_timeline(settings.database_path, 60, user_id=user_id, origin=shown),
        "stats": db.live_monitor_stats(settings.database_path, user_id=user_id, origin=shown),
        "activity": {"range": period, "source": shown,
                     **db.live_activity(settings.database_path, since, bucket_seconds, user_id=user_id,
                                        origin=shown)},
    }))
    # Counters and address names of the operator's current (or last) capture.
    traffic = monitor.traffic_for(user_id)
    devices = traffic.get("devices", [])
    addresses = describe_addresses((row["address"] for row in devices), local_broadcasts(),
                                   _simulated_device_names()) if devices else {}
    for address, hostname in public_hostnames(row["address"] for row in devices if not row["local"]).items():
        addresses[address].update(hostname)
    status["traffic"] = {**traffic, "addresses": addresses}
    # Learning of the network's normal traffic and the limits this account learned.
    status["baseline"] = monitor.baseline_status(user_id)
    # When an anomaly counts as a suspected attack (sustained) instead of an isolated one.
    status["confirmation"] = CONFIRMATION_RULE
    simulator = _simulator()
    status["simulator"] = ({"enabled": True, **simulator.status()} if simulator is not None
                           else {"enabled": False})
    return jsonify(status)


@api_bp.get("/monitoring/interfaces")
@login_required
def monitoring_interfaces():
    """Network interfaces the server can capture on, for the interface picker.

    Only adapters attached to a network and loopback are listed; `hidden` counts
    the virtual or disconnected adapters that were left out.
    """
    settings, _, _ = _parts()
    try:
        interfaces = list_interfaces()
    except RuntimeError as error:
        return jsonify({"error": str(error), "interfaces": []}), 503
    shown = selectable_interfaces(interfaces, settings.capture_interface)
    return jsonify({"interfaces": shown, "hidden": len(interfaces) - len(shown),
                    "configured": settings.capture_interface or None})


OTHER_ACCOUNT_CAPTURE = ("A capture started by another account is running on this server. "
                         "Only that account can control it; it stops when that account stops it "
                         "or the server is restarted.")


def _refuse_other_accounts_capture(monitor):
    """A 403 answer while another account's capture runs; None when this account may act."""
    if monitor.status()["running"] and not monitor.owned_by(session["user_id"]):
        return jsonify({"error": OTHER_ACCOUNT_CAPTURE}), 403
    return None


@api_bp.post("/monitoring/start")
@login_required
def monitoring_start():
    _, _, monitor = _parts()
    payload = request.get_json(silent=True) or {}
    refused = _refuse_other_accounts_capture(monitor)
    if refused:
        return refused
    # One interface ("interface") or several that are monitored together ("interfaces").
    chosen = payload.get("interfaces")
    if chosen is not None and not (isinstance(chosen, list) and chosen
                                   and all(isinstance(item, str) and item.strip() for item in chosen)):
        return jsonify({"error": "interfaces must be a list of interface names."}), 400
    try:
        status = monitor.start(interface=payload.get("interface"),
                               interfaces=chosen,
                               operator_id=session["user_id"],
                               learn_seconds=payload.get("learn_seconds"))
    except PermissionError as error:
        return jsonify({"error": str(error)}), 403
    except DetectionUnavailable as error:
        return jsonify({"error": str(error)}), 503
    except (ValueError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 400
    audit_log.info("Live monitoring started by %r on %r", session.get("username"),
                   status.get("interface"))
    return jsonify(status), 202


@api_bp.post("/monitoring/stop")
@login_required
def monitoring_stop():
    _, _, monitor = _parts()
    refused = _refuse_other_accounts_capture(monitor)
    if refused:
        return refused
    monitor.stop()
    audit_log.info("Live monitoring stopped by %r", session.get("username"))
    return jsonify(monitor.view(session["user_id"]))


@api_bp.post("/monitoring/baseline/learn")
@login_required
def monitoring_baseline_learn():
    """Start learning the normal traffic of the running capture.

    `seconds` sets the length; `only_if_missing` keeps limits already learned with
    this model on this interface and network, and a period that is already running.
    A capture starts the period itself when nothing learned applies to its network,
    so this request is for learning again on purpose.
    """
    _, _, monitor = _parts()
    payload = request.get_json(silent=True) or {}
    refused = _refuse_other_accounts_capture(monitor)
    if refused:
        return refused
    try:
        status = monitor.learn_baseline(payload.get("seconds"),
                                        only_if_missing=bool(payload.get("only_if_missing")))
    except DetectionUnavailable as error:
        return jsonify({"error": str(error)}), 503
    except (ValueError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 400
    if status.get("reused"):
        audit_log.info("Earlier limits of normal traffic kept by %r", session.get("username"))
        return jsonify(status), 200
    audit_log.info("Learning of normal traffic started by %r for %s seconds",
                   session.get("username"), status["learning"]["seconds"])
    return jsonify(status), 202


@api_bp.post("/monitoring/baseline/cancel")
@login_required
def monitoring_baseline_cancel():
    _, _, monitor = _parts()
    status = monitor.cancel_baseline(session["user_id"])
    audit_log.info("Learning of normal traffic cancelled by %r", session.get("username"))
    return jsonify(status)


@api_bp.post("/monitoring/baseline/forget")
@login_required
def monitoring_baseline_forget():
    """Drop the learned limits. A running capture then learns its network again."""
    _, _, monitor = _parts()
    status = monitor.forget_baseline(session["user_id"])
    audit_log.info("Learned limits of normal traffic forgotten by %r", session.get("username"))
    return jsonify(status)


def _simulator():
    return current_app.extensions["iiot"].get("simulator")


def _simulator_action(action, description):
    """Run one simulator command and report problems as JSON errors."""
    simulator = _simulator()
    if simulator is None:
        return jsonify({"error": "The device simulator is disabled on this server "
                                 "(IIOT_SIMULATOR_ENABLED)."}), 403
    # The simulated devices feed the running capture; another account's test is theirs.
    refused = _refuse_other_accounts_capture(_parts()[2])
    if refused:
        return refused
    try:
        status = action(simulator)
    except (ValueError, RuntimeError) as error:
        return jsonify({"error": str(error)}), 400
    audit_log.info("Device simulator: %s by %r", description, session.get("username"))
    return jsonify({"enabled": True, **status})


@api_bp.post("/simulator/start")
@login_required
def simulator_start():
    return _simulator_action(lambda simulator: simulator.start(), "devices started")


@api_bp.post("/simulator/stop")
@login_required
def simulator_stop():
    return _simulator_action(lambda simulator: simulator.stop(), "devices stopped")


@api_bp.post("/simulator/attack")
@login_required
def simulator_attack():
    payload = request.get_json(silent=True) or {}
    kind = str(payload.get("kind") or "")
    return _simulator_action(
        lambda simulator: simulator.start_attack(
            kind, source=payload.get("source"), target=payload.get("target"),
            seconds=payload.get("seconds") or 15),
        f"attack {kind!r} started")


@api_bp.post("/simulator/attack/stop")
@login_required
def simulator_attack_stop():
    return _simulator_action(lambda simulator: simulator.stop_attack(), "attack stopped")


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
