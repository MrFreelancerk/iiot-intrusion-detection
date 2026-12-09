# Project Architecture

**Status:** Approved  
**Version:** 1.1

## 1. Technology Stack

| Component | Technology |
|---|---|
| Frontend | HTML, CSS and vanilla JavaScript (changed from React + Vite, see §7) |
| Styling | Single handwritten stylesheet |
| Charts | Chart.js (bundled locally) for live data; server-rendered PNGs for training/evaluation graphs |
| Icons | Inline SVG |
| Backend | Python + Flask |
| Database | SQLite |
| Deep Learning | TensorFlow/Keras |
| Training Environment | Google Colab |
| Inference Environment | Local CPU |
| Dataset | CICIoT2023 |
| Version Control | GitHub |

## 2. Approved Directory Structure

```text
iiot-intrusion-detection/
├── frontend/
│   ├── index.html          # login
│   ├── register.html
│   ├── dashboard.html
│   ├── upload.html
│   ├── evaluation.html
│   ├── monitoring.html
│   ├── detection.html
│   ├── history.html
│   ├── about.html
│   └── assets/
│       ├── css/styles.css
│       ├── js/
│       └── vendor/chart.umd.min.js
├── backend/
│   ├── routes/
│   ├── detection/
│   │   ├── packet_capture.py
│   │   ├── feature_extraction.py
│   │   ├── preprocessing.py
│   │   ├── predictor.py
│   │   ├── service.py
│   │   └── live_monitor.py
│   ├── models/
│   ├── database/
│   ├── app.py
│   ├── config.py
│   └── requirements.txt
├── training/
│   ├── notebooks/
│   │   └── CICIoT2023_Colab_Training.ipynb
│   ├── utils.py
│   ├── config.py
│   └── requirements.txt
├── dataset/
├── results/
│   ├── dataset/
│   ├── graphs/
│   ├── metrics/
│   ├── predictions/
│   └── training_history/
├── tests/
├── docs/
├── specs/
│   ├── constitution.md
│   ├── requirements.md
│   ├── architecture.md
│   ├── model-development.md
│   ├── model-tasks.md
│   ├── plan.md
│   └── tasks.md
├── AGENTS.md
├── .gitignore
└── README.md
```

## 3. Module Boundaries

- frontend/: User interface and API communication.
- backend/: Application services, network monitoring and model inference.
- training/: Google Colab training and evaluation notebooks.
- backend/models/: Trained models and fitted preprocessing artifacts.
- dataset/: Local dataset references and instructions.
- results/: Actual experimental outputs.
- tests/: Automated verification.
- docs/: Student-facing documentation.
- specs/: Development specifications and acceptance criteria.

## 4. Architectural Constraints

- Preserve the approved directory structure.
- Do not rename or relocate existing modules without approval.
- Create implementation files progressively as required.
- Keep training independent from application execution.
- Maintain consistent feature definitions and preprocessing across training and inference.
- Do not perform expensive model training locally.
- Do not introduce unnecessary architectural complexity.
- Keep implementation understandable for final-year students.
- Store large datasets and model artifacts outside Git.
- Ensure the delivered application operates without an active Colab session.

## 5. Change Management

See §7 for the recorded frontend change.


Any proposed architectural change must document:

1. The reason for the change.
2. The affected modules.
3. The benefits and risks.
4. The impact on existing specifications.

Changes require explicit project owner approval before implementation.

## 6. Unresolved Technical Decisions

- Live packet feature extraction and training compatibility (still open; the live
  representation is explicitly experimental until a PCAP/CSV parity experiment passes).
- Confirm the intended display taxonomy for malware-related dataset labels currently grouped
  under WEB.
- Whether the client-approved display names MITM and MALWARE may be shown as aliases for
  SPOOFING and MIRAI (pending written client approval).

Dashboard updates use one-second HTTP polling of JSON endpoints. Polling was chosen over
WebSockets because it needs no extra dependency and is easier for students to explain.

These decisions require technical validation and must not be silently assumed.

## 7. Recorded Change: Frontend replaced with HTML/CSS/JavaScript

1. **Reason:** The client specification (§5 Web Application Requirements and §12 Final
   Deliverables) requires the delivered frontend in HTML, CSS and JavaScript. The
   previously approved React/Vite/Tailwind stack would not satisfy the client deliverable.
2. **Affected modules:** `frontend/` only. Flask remains the backend; the JSON API and
   SQLite schema are unchanged by this decision.
3. **Benefits and risks:** Removes the Node.js/Vite build step and dependency tree, keeps the
   demonstration runnable from a single Flask process, and is easier for final-year students
   to explain. Risk: no component framework, so shared markup is duplicated across pages and
   must be maintained by hand.
4. **Impact on existing specifications:** `specs/model-development.md` training artifacts,
   feature contract and inference contract are unaffected. Chart.js replaces Recharts for
   live charts; the training notebooks already emit static PNG graphs, which the evaluation
   page displays directly.

Approved by the project owner in the request dated 2026-12-07.

## 8. Recorded Change: six stage notebooks replaced by one standalone notebook

1. **Reason:** The project owner runs the whole pipeline from a single self-contained notebook
   (`training/notebooks/CICIoT2023_Colab_Training.ipynb`, executed on Kaggle) and asked for the
   six stage notebooks to be removed on 2026-12-08.
2. **Affected modules:** `training/notebooks/` only. `training/config.py`, `training/utils.py`,
   the exported artifact contract and every inference module are unchanged.
3. **Benefits and risks:** One file to run, review and submit, with no hidden state passed
   between six Colab sessions. Risk: the export no longer consists of six small,
   independently reviewable stages, so the notebook itself must keep the stage boundaries,
   printed summaries and persistent outputs readable.
4. **Impact on existing specifications:** `specs/model-development.md` §2 (repository tree)
   and §10 (notebook execution contract) and `specs/model-tasks.md` M08 now describe one
   notebook instead of six. The 46-feature contract, split, threshold policy, hold-out
   evaluation and artifact/manifest requirements are unaffected.

Approved by the project owner in the request dated 2026-12-08.

## 9. Recorded Decision: 46-feature contract confirmed

1. **Reason:** The project owner confirmed that the intended CICIoT2023 input contract is the
   existing 46 numerical features, not 71.
2. **Affected modules:** Documentation only. `training/config.py`, the exported feature schema,
   models and inference code already use the same 46 source columns.
3. **Benefits and risks:** Removes ambiguity and prevents fabricated or incompatible inputs.
   The live extractor still needs parity validation against the dataset-producing extractor.
4. **Impact on existing specifications:** The 46-feature list in
   `specs/model-development.md` remains authoritative; references describing 71 as a pending
   requirement are superseded.

Confirmed by the project owner on 2026-12-08.
