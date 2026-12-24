# Academic project documentation

Deep Learning Based Anomaly Detection and Intrusion Identification in IIoT Networks

This folder holds the technical and academic documentation of the project as it stood on
13 December 2026 (commit `cd0c3b0` with its uncommitted changes, model bundle `final-03`).
It is the reference for the college project report, the presentation, the demonstration and
the viva examination. Nothing in this folder is read by the application.

## The reference document

| File | Content |
|---|---|
| `Academic-Project-Reference.docx` | Complete document for Microsoft Word: headings, tables, pictures, native equations, table of contents, list of figures, list of tables |
| `Academic-Project-Reference.pdf` | The same document, exported from Word |
| `Academic-Project-Reference.md` | The same content as one Markdown file |

## The viva guide

| File | Content |
|---|---|
| `Viva-Guide.pdf` | Everything for the evaluation: Part A the demonstration sequence, Part B 101 questions with answers, Part C what to settle before the submission and the viva, including the statements that must not be made |
| `Viva-Guide.docx` | The same guide for Microsoft Word |
| `viva/` | Its Markdown sources |

## Deliverables and where they are

| No. | Deliverable | Location |
|---|---|---|
| 1 | Comprehensive academic project reference document | `Academic-Project-Reference.docx`, `.pdf`, `.md` |
| 2 | Individual chapter source documents | `chapters/` (25 chapters and the front matter) |
| 3 | System and model workflow diagrams | `diagrams/png`, `diagrams/svg`, sources in `diagrams/src` (01 to 11, 20 to 22) |
| 4 | UML and database diagrams | `diagrams/` (12 to 19) |
| 5 | Verified experimental graphs | `figures/graphs/`; described in `chapters/20-required-graphs-and-experimental-visualizations.md` |
| 6 | Application screenshots with captions | `figures/screenshots/`; captions in chapters 13, 14, 16, 17 and 18 |
| 7 | Model architecture diagrams | `diagrams/png/09-autoencoder-architecture.png`, `diagrams/png/10-ann-architecture.png` |
| 8 | Dataset feature dictionary | `docs/feature-dictionary.md` |
| 9 | API reference | `docs/api-reference.md` |
| 10 | Software testing report | `chapters/21-software-testing.md` |
| 11 | Client requirement traceability matrix | `docs/requirements-traceability.md` |
| 12 | Installation and execution guide | `chapters/22-installation-and-execution-guide.md` |
| 13 | Project demonstration guide | `Viva-Guide.pdf`, Part A (`viva/A-demonstration-guide.md`) |
| 14 | Viva questions and answers | `Viva-Guide.pdf`, Part B (`viva/B-questions-and-answers.md`) |
| 15 | Verified bibliography | `chapters/25-references-and-bibliography.md` |
| 16 | Information required before final submission | `Viva-Guide.pdf`, Part C (`viva/C-before-the-submission-and-the-viva.md`) |

## Evidence

The folder `evidence/` holds the records behind the numbers of the document.

| File | Content |
|---|---|
| `facts.json` | Values read from the model bundle and the result files of the training run |
| `unit-tests-2026-12-13.log`, `.summary.json` | Output of the 139 automated tests |
| `worked-examples-final-03.json` | Intermediate values of the numerical examples and the check of the 31 stored records. The values can be recomputed with `tools/worked_examples.py` |
| `test-environment-run-2026-12-13.json` | Record of the run of the application during which the screenshots were taken |
| `page-texts-2026-12-13.json` | Text of every page as it was displayed |
| `application-snapshot.json` | File list and checksums of the documented copy of the application |
| `sample-upload-31-held-out-records.csv` | The 31 held-out dataset records of the bundle as a file for the upload page |
| `live_feature_diagnosis_final-03_normal_only.json` | Scores of 108 windows of normal simulated traffic with the installed bundle (Chapter 13) |
| `local_baseline_acceptance_final-03.json` | Record of the acceptance run of the learned limits (Chapter 13) |
| `attack_confirmation_acceptance_final-03.json` | Record of the acceptance run of the confirmation of suspected attacks (`docs/live-feature-diagnosis.md` §11) |
| `live_monitoring_scenarios_acceptance_final-03.json` | Record of the runs on a hotspot network: learning before judging, limits per network, devices seen too seldom, sources shown apart (`docs/live-feature-diagnosis.md` §12) |
| `literature-search-results.json` | Record of the bibliographic check |

## Changing and rebuilding the document

1. Edit the Markdown files in `chapters/` (report) or `viva/` (viva guide). They use a small subset of
   Markdown, described at the top of `tools/build_report.py`.
2. Diagrams: edit the Mermaid file in `diagrams/src` and render it with
   `python tools/render_diagrams.py <path to mermaid.min.js> <diagram name>`
   (needs Microsoft Edge and the Python package `websocket-client`), or paste the source into
   https://mermaid.live and export the picture.
3. Build the Word file: `python tools/build_report.py` for the report (it also writes the combined
   Markdown file) or `python tools/build_report.py viva` for the viva guide (standard library only).
4. Fill the table of contents and export the PDF:
   `powershell -ExecutionPolicy Bypass -File tools\finish_in_word.ps1 -DocxPath Academic-Project-Reference.docx -PdfPath Academic-Project-Reference.pdf`
   (needs Microsoft Word; on a slow computer this step takes several minutes). For the viva guide use
   `-DocxPath Viva-Guide.docx -PdfPath Viva-Guide.pdf`.
   Without the script, open the Word file, press Ctrl+A and F9, and save as PDF.
   Do not end the Word process while the step runs. Word would then report at the next
   opening that the file caused a serious error, and the script fails with "Command failed"
   while opening the document. In that case open the Word file once by hand, answer Yes,
   close it and run the step again.

Step 3 overwrites the Word file. Changes made directly in Word are lost when the document is
built again, so either edit the Markdown sources or stop rebuilding once the Word file is
being edited by hand.

## Before the report is submitted

Read Part C of `Viva-Guide.pdf`. It lists the missing
information (college format, names, the client's original document, evidence of the training
platform), the open work (reading the cited papers, the validation on IIoT devices) and the
statements that must not be made without further evidence.
