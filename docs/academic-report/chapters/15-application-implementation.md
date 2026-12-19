# Chapter 15. Application Implementation

## 15.1 Technology stack

Table 15.1 lists the technologies that the delivered application actually uses. The client document asked for a Flask backend and a frontend of HTML, CSS and JavaScript, and the delivered stack is exactly that. No component was replaced by another technology during development.

**Table 15.1** Technology stack of the delivered application

| Layer | Technology | Use in the project |
|---|---|---|
| Pages | HTML, one CSS file, JavaScript without a framework | Eight pages in `frontend`; no build step, the files are served as they are |
| Charts | Chart.js 4.4.7, stored locally | All charts of the dashboard, monitoring and detection pages |
| Fonts | Three font families stored locally as WOFF2 files | No request to an external server |
| Web framework | Flask 3.1.3 | Routes, sessions, JSON responses |
| Web server | Waitress 3.0.2 | Serves the Flask application with eight threads |
| Database | SQLite through the module `sqlite3` of Python | Users, batches and detections in one file |
| Models | TensorFlow 2.21.0 with Keras 3.15.1 | Loading and running the autoencoder and the classifier on the processor |
| Preprocessing | NumPy, pandas, scikit-learn, joblib | CSV reading, validation, the fitted scaler |
| Packet capture | Scapy 2.8.0 with Npcap or libpcap | Live monitoring |
| Training | The same Python packages and Matplotlib in a cloud notebook | Not part of the running application |

## 15.2 Frontend architecture

The frontend consists of eight HTML files, one stylesheet and seven script files. The file `common.js` is loaded by every page and provides what all pages share. Each page then has its own script.

1. **Shell.** The function `mountShell` builds the navigation sidebar and the top bar with the page title, the theme switch, the notification bell, the clock in Indian Standard Time and the user name.
2. **Requests.** The function `api` sends a request to the server with the session cookie, converts the answer from JSON and turns an error answer into an error with the message of the server. An answer with status 401 sends the browser to the sign-in page.
3. **Time and numbers.** All times are formatted in Indian Standard Time with one shared formatter, and numbers and percentages with shared helpers.
4. **Theme.** A light and a dark theme are available. The choice is stored in the browser.
5. **Alerts.** The functions for the alert banner, the toast messages and the notification list of Chapter 18.

The pages obtain their data by polling. The dashboard asks the server every 5 seconds, the monitoring page every 2 seconds and the detection page every 6 seconds. There is no WebSocket connection and no server push. Text that comes from the server is escaped before it is inserted into a page.

One defect was found while the pages were inspected for this document. The page About Project loads `common.js` but no page script, and `mountShell` is called only by the page scripts. The About page is therefore displayed without the sidebar and without the top bar (Figure 16.16), and the operator has to use the back button of the browser to leave it. The defect exists in the committed version and in the working copy. It was not corrected, because this documentation task did not permit changes to the application; it is listed in Appendix E.

## 15.3 Backend architecture

The function `create_app` in `backend/app.py` builds the application. It reads the settings, configures the session cookie, installs the security functions, initialises the database, creates the detection service and the live monitor, creates the simulator if it is enabled, and registers three groups of routes: pages, authentication and the JSON interface.

Three objects live for the whole run of the server and are shared by all requests.

1. The **detection service** (`DetectionService`) loads the model bundle once, on first use or at start, and keeps the predictor in memory. A lock ensures that two requests cannot load it at the same time. It also keeps a small cache of dashboard query results, which is emptied whenever the stored data change.
2. The **live monitor** (`LiveMonitor`) owns the capture thread, the counters per device and the learned limits.
3. The **simulator** (`SimulatedNetwork`) exists only when the setting `IIOT_SIMULATOR_ENABLED` is true.

Waitress runs the application with eight worker threads. A request that takes long, such as a large upload, therefore does not block the polling of other pages.

## 15.4 Database

The database is one SQLite file, by default `backend/database/iiot.sqlite3`. The schema and every query are kept in the single module `backend/database/db.py`. Figures 7.18 and 7.19 show the structure.

**Table 15.2** Tables and important fields of the database

| Table | Field | Meaning |
|---|---|---|
| `users` | `username` | Unique without regard to upper and lower case |
| `users` | `password_hash` | Salted hash; the password itself is never stored |
| `batches` | `user_id` | The user who uploaded the file or started the capture |
| `batches` | `mode` | `csv` for an uploaded file, `live` for a captured window |
| `batches` | `origin` | `network` or `simulated` for live batches; empty for uploads |
| `batches` | `filename`, `rows`, `duration_ms` | Name of the uploaded file, number of records and processing time |
| `detections` | `batch_id` | The batch to which the record belongs; deleting the batch deletes its detections |
| `detections` | `traffic_status` | `NORMAL` or `ANOMALY` |
| `detections` | `predicted_category` | One of the eight categories |
| `detections` | `detection_status` | One of the three outcome texts of Table 12.1 |
| `detections` | `reconstruction_error`, `threshold` | The error of the record and the threshold or learned limit that judged it |
| `detections` | `confidence` | Probability of the reported category; empty for normal records |
| `detections` | `source_ip`, `destination_ip`, `protocol` | Present for captured windows and for file rows that supply them |
| `detections` | `inference_ms`, `detected_at` | Processing time per record and time of the prediction in UTC |
| `detections` | `detail_json` | The complete prediction as JSON text, including the eight class probabilities |

One uploaded file is one batch with many detections. In live monitoring every window is a batch of its own with exactly one detection, which is why the project database holds almost as many batches as detections. Several indexes serve the dashboard: its counters and time series are answered from covering indexes without reading the wide detection rows. The database is opened in write-ahead logging mode, so that the capture thread can write while pages read, and foreign keys are enforced.

The database stores no alerts, no devices and no audit trail. Alerts exist in the browser only (Chapter 18), devices are derived from the addresses in the detections, and the audit messages go to the log of the server.

## 15.5 Authentication and sessions

Registration and sign-in are implemented in `backend/routes/auth.py`.

1. A user name has 3 to 32 letters, digits or underscores. A password has at least 8 characters.
2. Passwords are stored as salted hashes with the functions of Werkzeug, the library on which Flask is built.
3. A successful sign-in stores the user identifier and name in a session cookie that is signed with the secret key of the server. The cookie cannot be read by scripts and carries the SameSite setting `Lax`, so that it is not attached to requests that another website sends in the background.
4. A session lasts 8 hours, or 30 days when "Keep me signed in" is ticked. The lifetime is checked by the server and not only by the expiry date of the cookie.
5. A failed sign-in returns the same message for an unknown user and for a wrong password. After five failures for the same user name and client address further attempts are refused for 60 seconds with status 429.
6. Self-registration can be switched off with `IIOT_ALLOW_REGISTRATION=false`. Accounts are then created with `python -m backend.manage create-user`.
7. Every protected page redirects to the sign-in page without a session, and every protected interface request answers with status 401.

The secret key is taken from the setting `IIOT_SECRET_KEY` or, if this is not set, generated once and kept in a file beside the database that is excluded from version control.

The application has no roles, but every account has its own workspace: a user sees only the detections of the files it uploaded and the captures it started, and a new account starts with an empty dashboard and monitoring page. The server runs one capture at a time; while one account captures, the others see that the capture is in use but not its traffic, and cannot stop it. Every account can start a capture and upload files.

## 15.6 Loading of the trained models

The bundle in `backend/models` consists of nine files: the two models, the scaler, the feature schema, the class mapping, the threshold file, the metadata, the fixture of 31 held-out records and the manifest. The class method `Predictor.from_directory` loads it in a fixed order and refuses the bundle at the first failed check.

1. The manifest is read. It must have format version 1 and list a SHA-256 checksum for each of the eight other files. Every checksum is recomputed and compared.
2. The feature schema, the class mapping and the threshold file are read and checked: 32-bit features, eight distinct classes with BENIGN first, a comparison rule of "greater than", and a finite threshold that is not negative.
3. The metadata must name the same run, features and classes as the manifest and the schema.
4. The scaler is loaded and must have as many features as the schema.
5. Both Keras models are loaded on the processor, and their input and output sizes are compared with the schema and the class list.

The server performs this loading at start and writes the result to its log, for example "Model bundle verified: 25 features, 8 classes, detection threshold 0.7122". If the bundle is missing or damaged, the application still starts; uploads and monitoring then answer with status 503, and the dashboard shows a notice with the button "Retry loading".

A new bundle is installed with `python -m backend.artifacts`, which accepts the archive or folder written by the notebook, verifies the checksums, refuses development runs unless they are explicitly allowed, and copies the model files and the result files to their places.

The checksums protect against damaged or mixed-up files. They do not protect against a bundle from an untrusted author, because loading a scaler file or a model file can execute code. Bundles must therefore only be taken from the project's own training runs, and the source code states this condition.

## 15.7 Prediction processing for uploaded files

The route `POST /api/upload` accepts one file with the extension `.csv`. Flask refuses requests above 64 MB. The file is read in chunks of 5,000 rows and refused when it has more than 200,000 rows. The method `predict_frame` of the detection service then validates the required columns of the whole file, creates the batch, predicts chunks of 2,048 rows, inserts their detections and finally writes the row count and the duration to the batch. If anything fails after the batch was created, the batch and its detections are deleted. The answer contains the counts and the first 100 predictions as a preview; all rows remain available through the download `GET /api/batches/<id>/predictions.csv`.

## 15.8 Monitoring updates

The capture thread stores one detection for every window, independently of any page. A monitoring page that is open asks `GET /api/monitoring/status` every two seconds. The answer combines five parts: the state of the capture (running, interface, origin, packets captured, windows processed, last error), the latest 60 live detections with summary counts, the counters per device and per protocol, the state of the learned limits, and the state of the simulator. The part that comes from the database is cached until a new record is stored. The page redraws its card, numbers, charts, table and alerts from this one answer.

## 15.9 Interface between pages and server

All data are exchanged as JSON over HTTP on the same origin. Table 15.3 gives an overview of the 26 endpoints; Appendix B documents the parameters and responses of each.

**Table 15.3** Overview of the JSON interface

| Group | Endpoints | Purpose |
|---|---|---|
| Authentication | `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/session` | Accounts and sessions |
| State | `GET /api/health`, `GET /api/model/status`, `POST /api/model/reload` | Availability of the server and of the model bundle |
| Dashboard | `GET /api/dashboard` | All figures of the dashboard for one source and one time range |
| File analysis | `POST /api/upload`, `GET /api/batches/<id>/predictions.csv` | Offline prediction and download of its results |
| History | `GET /api/detections`, `GET /api/detections/export.csv` | Stored detections with filters, and their export |
| Monitoring | `GET /api/monitoring/status`, `GET /api/monitoring/interfaces`, `POST /api/monitoring/start`, `POST /api/monitoring/stop` | Live capture |
| Learned limits | `POST /api/monitoring/baseline/learn`, `POST /api/monitoring/baseline/cancel`, `POST /api/monitoring/baseline/forget` | Learning period and removal of the limits |
| Test environment | `POST /api/simulator/start`, `POST /api/simulator/stop`, `POST /api/simulator/attack`, `POST /api/simulator/attack/stop` | Simulated devices and attacks |
| Evaluation | `GET /api/evaluation`, `GET /api/graphs/<folder>/<file>`, `GET /api/evaluation/report.csv` | Stored metrics and graphs of the training run |

Besides these, the server delivers the pages `/login`, `/register`, `/dashboard`, `/monitoring`, `/detection`, `/upload`, `/evaluation` and `/about` and the files under `/assets`. The address `/history` redirects to `/detection`, because the two former pages were merged.

## 15.10 Validation and error handling

Errors are returned as JSON objects of the form `{"error": "message"}` with a matching status code. The pages show the message of the server to the operator. Table 15.4 lists the situations that are handled.

**Table 15.4** Error situations and responses of the server

| Situation | Status | Behaviour |
|---|---|---|
| Request without a session | 401 | Interface answers with "Authentication required"; pages redirect to the sign-in page |
| Wrong user name or password | 401 | One generic message |
| Too many failed sign-ins | 429 | Message with the remaining seconds and a `Retry-After` header |
| Invalid user name or short password at registration | 400 | Message that states the rule |
| Registration while self-registration is switched off | 403 | Message that refers to the administrator |
| No file, or a file that is not `.csv` | 400 | Message; nothing is stored |
| File larger than 64 MB | 413 | Message with the limit |
| More than 200,000 rows, an empty file, or text that is not valid UTF-8 | 400 | Message; nothing is stored |
| Missing or duplicated feature column | 400 | Message that names the columns |
| Missing, non-numeric, infinite or overflowing value | 400 | Message with the row position and the feature; nothing is stored |
| Model bundle missing or damaged | 503 | Message with the cause; the dashboard offers "Retry loading" |
| Capture not authorised | 403 | Message that names the setting |
| Unknown interface, or capture already running | 400 | Message; for an unknown interface the available names are listed |
| Capture thread fails, for example for lack of permission | 200 on the status request | The field `last_error` carries the cause and the page shows it |
| Simulator not enabled | 403 | Message that names the setting |
| Request from another website that would change data | 403 | Refused before it reaches a route |
| Unknown dashboard source or time range | 400 | Message |
| No stored predictions for a batch, or an unknown graph | 404 | Message |
| Unexpected error in the server | 500 | A general message to the client; the details are written to the log of the server only |

## 15.11 Security considerations

The following measures are implemented in `backend/security.py`, `backend/routes/auth.py` and `backend/serve.py`.

1. A Content Security Policy allows scripts, styles, fonts and connections from the server itself only. The one small inline script at the top of each page is allowed through its hash, which is computed at start.
2. Further headers forbid embedding the pages in frames, forbid guessing of content types and restrict the referrer. Answers of the interface are marked as not cacheable.
3. Requests that change data are refused when their `Origin` or `Referer` header names another site.
4. The audit log records registrations, sign-ins and failed sign-ins, uploads, model reloads, and every start and stop of capture, learning and simulated attacks, each with the user name.
5. The name of the capture interface is disclosed by the health request to signed-in users only.
6. When the server is bound to an address other than the local one, it writes warnings to the log if self-registration is open or cookies are not marked secure.
7. Live capture requires the explicit setting `IIOT_CAPTURE_AUTHORIZED=true`, and the simulator accepts loopback addresses only.

The following points are not covered and are stated as limitations: the application uses plain HTTP unless a proxy with HTTPS is placed in front of it, the lockout counters are kept in memory and are cleared by a restart, there are no user roles, and stored detections are not encrypted.

## 15.12 Application startup and configuration

The command `python -m backend.serve` starts the application. It reads the settings, configures logging, creates the application, loads and verifies the model bundle, writes warnings for unsafe settings, registers a function that stops a running capture when the server exits, and starts Waitress. The scripts `run.ps1` for Windows and `run.sh` for Linux wrap this command: they create the virtual environment on first use, install the requirements, enable capture and the simulator unless these settings are already set, and start the server.

All settings are environment variables, so no secret and no machine-specific path is written into the code. Table 15.5 lists them with their default values.

**Table 15.5** Settings of the application

| Variable | Default | Meaning |
|---|---|---|
| `IIOT_HOST`, `IIOT_PORT`, `IIOT_THREADS` | 127.0.0.1, 5001, 8 | Address, port and worker threads of Waitress |
| `IIOT_DATABASE_PATH` | `backend/database/iiot.sqlite3` | Database file |
| `IIOT_MODEL_DIR`, `IIOT_RESULTS_DIR` | `backend/models`, `results` | Model bundle and result files |
| `IIOT_SECRET_KEY` | Generated once and stored locally | Key that signs the session cookie |
| `IIOT_MAX_UPLOAD_MB`, `IIOT_MAX_UPLOAD_ROWS` | 64, 200000 | Limits of an uploaded file |
| `IIOT_INFERENCE_BATCH` | 2048 | Records per model call and database transaction |
| `IIOT_LOGIN_MAX_ATTEMPTS`, `IIOT_LOGIN_LOCKOUT_SECONDS` | 5, 60 | Lockout after failed sign-ins |
| `IIOT_ALLOW_REGISTRATION` | true | Self-registration |
| `IIOT_CAPTURE_AUTHORIZED` | false | Must be true before any capture can start |
| `IIOT_CAPTURE_INTERFACE` | empty | Interface used when the page does not send one |
| `IIOT_CAPTURE_WINDOW`, `IIOT_CAPTURE_WINDOW_SECONDS` | 10, 5 | Size and maximum age of a window |
| `IIOT_CAPTURE_GROUPING` | conversation | Grouping of packets into windows |
| `IIOT_SIMULATOR_ENABLED` | false | Makes the test environment available |
| `IIOT_SECURE_COOKIES`, `IIOT_TRUSTED_PROXIES` | false, 0 | Operation behind an HTTPS reverse proxy |
| `IIOT_LOG_LEVEL`, `IIOT_LOG_FILE` | INFO, empty | Logging |

The start scripts set `IIOT_CAPTURE_AUTHORIZED` and `IIOT_SIMULATOR_ENABLED` to true when they are not set, so the defaults of the table apply only when the server is started directly.

## 15.13 Selected code excerpts

Further excerpts are given where they belong: the scaling code in Section 9.9 and the two-stage rule in Section 12.5. Two short excerpts complete the picture here.

The decorator that protects every interface route, from `backend/routes/auth.py`:

```
def login_required(view):
    """API guard: return JSON 401 instead of an HTML login page."""

    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify({"error": "Authentication required."}), 401
        return view(*args, **kwargs)

    return wrapped
```

The first lines of the method that starts a capture, from `backend/detection/live_monitor.py`. They show that the authorisation is checked before anything else happens and that an unknown interface is refused with a clear message:

```
def start(self, interface=None, operator_id=None):
    if not self.settings.capture_authorized:
        raise PermissionError(
            "Live capture is disabled. Set IIOT_CAPTURE_AUTHORIZED=true only on a "
            "network you are authorized to monitor."
        )
    interface = (interface or self.settings.capture_interface).strip()
    if not interface:
        raise ValueError("No capture interface configured (IIOT_CAPTURE_INTERFACE).")
    available = list_interfaces()
    chosen = find_interface(interface, available)
    if chosen is None:
        names = ", ".join(sorted(item["name"] for item in available))
        raise ValueError(f"Unknown network interface {interface!r}. Available: {names}")
    origin = "simulated" if chosen["loopback"] else "network"
```

In the second excerpt three comment lines of the original are omitted.
