# API Reference

The JSON interface of the web application, as served by `backend/routes/auth.py` and `backend/routes/api.py` (state of 19 December 2026). Chapter, section, table and figure numbers such as Section 8.6 refer to the project report, `docs/academic-report/Academic-Project-Reference.pdf`.

## 1. Conventions

All endpoints are served by the same server as the pages, by default at `http://127.0.0.1:5001`. Requests and responses use JSON unless a table states otherwise. Every endpoint except those of Table 1 and the health request requires a session; without one the answer is status 401 with `{"error": "Authentication required."}`. Every error has the form `{"error": "message"}`. Requests that change data are refused with status 403 when their `Origin` or `Referer` header names another site. Times in JSON responses are UTC in ISO 8601 form; times in CSV exports are Indian Standard Time with the offset. A stored result has one of four values of `detection_status`: `Normal`, `Suspected intrusion`, `Unclassified anomaly requiring investigation` and, for live captures only, `Isolated anomaly` (above its limit but not part of a sustained run of anomalies of one device; `predicted_category` is then `BENIGN`, and `detail.candidate_category` holds the classifier's answer). In the dashboard summary `unclassified` counts every anomaly without a reported attack and `isolated` the isolated ones among them. Every account sees only its own data: uploads, detections, exports, live batches and learned limits belong to the signed-in account, and a batch of another account is answered like one that does not exist (404). The server runs one capture at a time; while a capture started by another account is running, the capture, learning and test-environment requests of Tables 4 and 5 are refused with status 403.

## 2. Authentication

**Table 1** Authentication endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/auth/register` | POST | Create an account and sign in | JSON or form: `username` (3 to 32 letters, digits, underscores), `password` (at least 8 characters) | 201 with `ok`, `username`; session cookie | 400 invalid input or name taken; 403 self-registration disabled |
| `/api/auth/login` | POST | Start a session | `username`, `password`, optional `remember` (true extends the session to 30 days) | 200 with `ok`, `username`; session cookie | 401 invalid user name or password; 429 locked, with `Retry-After` |
| `/api/auth/logout` | POST | End the session | None | 200 with `ok` | None |
| `/api/auth/session` | GET | Ask whether a session exists | None | 200 with `authenticated`, `username` | 401 with `authenticated: false` |

## 3. State of the server and the model

Table 2 describes the three endpoints that report the state of the server and of the model bundle and that reload the bundle.

**Table 2** State endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/health` | GET | Basic state; no session needed | None | `ok`, `models_available`, `registration_open`, `capture_authorized`, `capture_interface` (only for signed-in users), `monitor_running`, `simulator_enabled` | None |
| `/api/model/status` | GET | State of the model bundle | None | Loaded: `available: true`, `message`, `features`, `classes`, `threshold`, `attack_threshold`, `model_directory`. Not loaded: `available: false`, `message`, `model_directory` | None |
| `/api/model/reload` | POST | Try to load the bundle again after a failed attempt | None | Same as the status | None |

## 4. Dashboard, file analysis and history

The endpoints behind the dashboard, the upload page and the history page are described in Table 3.

**Table 3** Dashboard, upload and history endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/dashboard` | GET | All figures of the dashboard for one selection | Query: `source` = `all`, `csv`, `live` or `simulated`; `range` = `1h`, `24h`, `7d`, `30d` or `all` | `summary` (total, normal, anomalous, attacks, unclassified, autoencoder_flagged, batches, anomaly_rate, attack_rate, last_detection), `categories`, `attack_category_breakdown` (attack types with count and mean confidence), `verdict_protocol_matrix` (protocols, and rows for normal, unconfirmed and each attack type with counts per protocol), `error_ratio_buckets` (records by error ÷ limit in five bands, split by outcome), `conversations` and `uploads` (count, with_attacks and the first six sender → receiver pairs, or uploaded files, with normal, unclassified and attacks), `addresses` (for each address on the page its kind `local`, `internet` or `group`, its role `self` or `gateway` on the network this computer is on now, and the name of a simulated device), `recent`, `recent_suspicious`, `activity` (bucket_seconds and buckets with start, normal, unclassified, attacks), `kpis` (devices, attack_source_devices, affected_device_count, affected_devices, records_by_source, attack_events, attack_events_by_type, attack_event_gap_seconds), `scope`, `monitor`, `model` | 400 unknown source or range |
| `/api/upload` | POST | Predict every row of a CSV file and store the result | Multipart form with the field `file`; name ending in `.csv`; at most 64 MB and 200,000 rows | 201 with `batch_id`, `rows`, `duration_ms`, `normal`, `anomalies`, `attacks`, `category_counts`, `preview` (first 100 predictions), `preview_truncated`, `filename` | 400 invalid file or values; 413 too large; 503 model bundle unavailable |
| `/api/batches/<id>/predictions.csv` | GET | Download all predictions of one batch | Path: batch identifier | CSV with id, detected_at, traffic_status, predicted_category, detection_status, reconstruction_error, threshold, confidence, source_ip, destination_ip, protocol, inference_ms | 404 no predictions for the batch |
| `/api/detections` | GET | Page through the stored detections, newest first | Query: `limit` (1 to 500, default 50), `offset`, `category`, `status` (`ANOMALY` or `NORMAL`) | `total` and `items`; each item holds the columns of the detection and `detail`, the complete prediction with the class probabilities | 400 invalid limit, offset or category |
| `/api/detections/export.csv` | GET | Export all detections that match the filters | Query: `category`, `status` | CSV file `attack_history.csv` with the same columns as the batch download | None |

## 5. Live monitoring and learned limits

Table 4 describes the seven endpoints for the capture and for the learned limits.

**Table 4** Monitoring endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/monitoring/status` | GET | Everything the monitoring page shows, for the signed-in account | Query: optional `range` = `15m` (default), `1h`, `24h`, `7d` or `30d`; optional `source` = `network` or `simulated` (the results of real networks or of the test environment; a running capture of the account decides, otherwise the source asked for, otherwise that of the last capture) | `activity` (`source`, and per time bucket of the range and in `totals`: `normal`, `isolated`, `unclassified`, `attacks` and, counted apart, `learning`), `confirmation` (the rule that makes an anomaly a suspected attack: `window_seconds`, `minimum_flagged`, `minimum_share`, and `minimum_flagged_unlearned` for batches that no learned limit judged), capture state (`running`, `interface`, `interface_id`, `origin`, `network` (the address ranges of the captured adapter), `network_changed_at` (set when the adapter joined another network during the capture), `packets_captured`, `windows_processed`, `last_window_at`, `last_error`, `started_at`), `recent` (latest 60 live detections of the source), `stats` (window, anomalies, attacks), `traffic` (counters and series per device and protocol), `baseline` (state of learning and learned limits), `simulator` | 400 unknown range or source |
| `/api/monitoring/interfaces` | GET | List the interfaces that can be captured | None | `interfaces` (id, name, description, address, addresses, loopback, connected), `hidden` (adapters left out because they are on no network) and `configured` | 503 capture library missing |
| `/api/monitoring/start` | POST | Start a capture. Without limits learned for this adapter on this network with the installed model, the capture starts a learning period itself and judges nothing before it has ended | JSON: optional `interface` (identifier, name or description), otherwise the configured interface; optional `learn_seconds` (30 to 900, default 180) for that learning period | 202 with the capture state | 403 capture not authorised; 400 unknown interface, invalid duration or already running; 503 model bundle unavailable |
| `/api/monitoring/stop` | POST | Stop the capture | None | 200 with the capture state | None |
| `/api/monitoring/baseline/learn` | POST | Learn the normal traffic of the running capture again | JSON: optional `seconds` (30 to 900, default 180); optional `only_if_missing` (keep limits that apply to this capture and a period that is already running) | 202 with the baseline state; 200 with `reused: true` when limits were kept | 400 no capture running, already learning or invalid duration; 503 model bundle unavailable |
| `/api/monitoring/baseline/cancel` | POST | Cancel a running learning period. Earlier limits apply again; without any that apply to the running capture, learning starts over | None | Baseline state | None |
| `/api/monitoring/baseline/forget` | POST | Delete the limits in use. A running capture then learns its network again; limits kept for other networks stay | None | Baseline state | None |

The baseline state has the fields `state` (`none`, `learning`, `active` or `stale`), `stale_reason` (`network`: learned on another network than the one being captured; `model`: learned with another model), `required` (the running capture has no limits that apply to it, so learning cannot be skipped), `message`, `rule` (percentile 99, margin 1.5, minimum of 5 batches), `default_seconds`, `bundle_threshold`, `learning` (seconds, seconds_left, extensions, batches, conversations, devices), `learned` (learned_at, seconds, origin, interface, network, run_id, one entry per pair and per device profile with batches, median, percentile, highest and limit, and `overall`, the limit of everything seen while learning) and `kept` (origin, interface, network and learned_at of the limits kept for other networks and for the test environment).

## 6. Test environment

The four endpoints of the test environment are given in Table 5.

**Table 5** Simulator endpoints (available only when `IIOT_SIMULATOR_ENABLED` is true)

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/simulator/start` | POST | Start the simulated devices | None | `enabled`, `running`, `started_at`, `devices` (name, address, role, description, messages_sent), `attack`, `attacks`, `errors` | 403 simulator disabled; 400 start failed |
| `/api/simulator/stop` | POST | Stop the simulated devices and any attack | None | As above | 403 simulator disabled |
| `/api/simulator/attack` | POST | Start a simulated attack | JSON: `kind` = `port_scan`, `udp_flood` or `connection_flood`; optional `source`, `target` (loopback addresses), `seconds` (default 15, at most 60) | As above, with the running `attack` and its `seconds_left` | 403 simulator disabled; 400 invalid attack, address or duration |
| `/api/simulator/attack/stop` | POST | Stop the running attack | None | As above | 403 simulator disabled |

## 7. Evaluation results

Table 6 describes the three endpoints that deliver the stored evaluation results, the graphs and the report file.

**Table 6** Evaluation endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/evaluation` | GET | Stored results of the training run | None | `metrics` (autoencoder, ann, hybrid, as written by the notebook), `graphs` (name and address of every picture), `missing` (result files that were not found), `model_metadata`, `threshold` | None; missing files are listed, not replaced |
| `/api/graphs/<folder>/<file>` | GET | One graph picture | Path: `folder` = `graphs` or `dataset`; file name | PNG picture | 404 unknown graph |
| `/api/evaluation/report.csv` | GET | All stored metrics as one table | None | CSV with model, section, metric, value | 404 no metrics stored |

## 8. Email alerts

Table 7 describes the endpoints of the Email Alerts page. Each account sees and changes only its own settings; the Brevo API key and the mail password are accepted but never returned. Emails are sent through the Brevo email API (`POST https://api.brevo.com/v3/smtp/email`, one HTML body with KPI cards) or an SMTP server (a text and an HTML part).

**Table 7** Email alert endpoints

| Endpoint | Method | Purpose | Request parameters | Response | Errors |
|---|---|---|---|---|---|
| `/api/alerts` | GET | Settings, grouping rules, attacks being reported and recent emails of the account | None | `settings` (enabled, delivery `brevo`/`smtp` (a new account is offered `brevo`), has_api_key, api_key_readable, api_key_encrypted, sender_name, recipients, smtp_host, smtp_port, smtp_security, smtp_username, sender, include_simulated, reminder_minutes, has_password, password_readable, password_encrypted, updated_at), `rules` (gather_seconds, quiet_seconds, max_per_hour, min_gap_seconds, max_incidents_listed, retry_seconds, reminder_choices, allowed_ports, max_recipients, delivery_choices), `summary` (alerts_last_hour, alerts_sent_24h, failed_24h, waiting, last_alert_at, last_test with created_at, status, sent_at, error), `open_incidents` (subject, role, origin, started_at, last_seen_at, batches, categories, start_notified_at), `emails` (latest 15: kind, created_at, subject, recipients, status `pending`/`sent`/`failed`/`cancelled`, attempts, next_attempt_at, error, provider `brevo`/`smtp` (who accepted a sent email), provider_id (Brevo's messageId)) | None |
| `/api/alerts` | PUT | Save the settings | JSON: `enabled`, `delivery` (`brevo` or `smtp`; missing keeps the saved one), `api_key` (Brevo, starts with `xkeysib-`; empty keeps the saved one), `sender_name` (shown as the sender, default "IIoT Intrusion Detection"), `recipients` (up to 5, comma separated), `smtp_host`, `smtp_port` (25, 465, 587, 1025 or 2525), `smtp_security` (`starttls`, `ssl` or `none`), `smtp_username`, `smtp_password` (empty keeps the saved one), `sender` (Brevo: the address confirmed under Senders; SMTP: empty uses the user name), `include_simulated`, `reminder_minutes` (0, 30, 60 or 240) | As GET | 400 invalid address, port, security or API key (a Brevo SMTP key `xsmtpsib-` is refused with a hint), a password that would travel unencrypted, or alerts switched on without recipients, sender, and the API key (Brevo) or server (SMTP) |
| `/api/alerts/test` | POST | Send a test email now with the saved settings | None | As GET, with the test email in `emails` | 400 settings incomplete or a second test within 30 seconds; 502 with `error` in plain words when Brevo or the mail server refused or could not be reached (for Brevo: wrong key, sender not confirmed, unrecognised IP address, no credits left or too many requests, with Brevo's own message quoted) |

## 9. Pages

The server also delivers the pages `/login`, `/register`, `/dashboard`, `/monitoring`, `/detection`, `/upload`, `/evaluation`, `/alerts` and `/about`, the static files under `/assets`, and redirects `/` to the dashboard or the sign-in page and `/history` to `/detection`. A protected page redirects to `/login` without a session.
