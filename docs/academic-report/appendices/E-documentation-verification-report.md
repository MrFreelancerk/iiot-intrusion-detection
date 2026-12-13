# Appendix E. Documentation Verification Report

## E.1 Scope and method

This report states how the documentation was verified and what the verification found. The documentation was prepared on 13 December 2026 from the project folder at commit `cd0c3b0` with its uncommitted changes. No file of the application was changed. Everything that the documentation task created lies in the folder `docs/academic-report`.

Table E.1 states what was inspected and what was executed, and where the record of each activity is kept.

**Table E.1** What was inspected and what was executed

| Activity | Extent | Record |
|---|---|---|
| Reading of the project rules and specifications | `AGENTS.md`, `specs/constitution.md`, `specs/architecture.md`, `specs/model-development.md`, `docs/client-requirements-review.md` and the further files of `docs` | Appendix C and Table E.3 |
| Reading of the source code | All modules of `backend`, `simulator`, `training`, the page scripts and the tests | Chapters 9 to 18 name the functions |
| Reading of the model bundle and result files | The nine bundle files; `results/metrics`, `results/dataset`, `results/graphs`, `results/training_history` | `evidence/facts.json` |
| Automated tests | All 139 tests, executed once | `evidence/unit-tests-2026-12-13.log` |
| Verification of the installed bundle | 31 stored records reproduced with the predictor of the application | `evidence/worked-examples-final-03.json` |
| Numerical examples | Intermediate values of four stored records computed with the installed models | The same file; Chapters 9 to 12 |
| Run of the application | A frozen copy started on a spare port with a copy of the database; all pages opened in a browser; one complete run of the test environment with a simulated port scan | `evidence/test-environment-run-2026-12-13.json`, `evidence/application-snapshot.json`, `figures/screenshots` |
| Literature check | Every reference looked up on the page of its publisher or identifier | `evidence/literature-search-results.json` |
| Checks of the document | Numbering of figures and tables, existence of every picture, cross-references, search for dash characters and dash bullets | Section E.5 |

Three things were not done. The models were not trained again. No capture was made on an industrial network. The complete texts of the cited papers were not read.

## E.2 Result of the required checks

The documentation task named thirteen points that had to be verified before completion. Table E.2 gives the result for each of them.

**Table E.2** Verification of the thirteen required points

| No. | Check | Result | Remark |
|---|---|---|---|
| 1 | All original client requirements are accounted for | Yes, as far as they are recorded | The client document itself is not in the repository; Appendix C uses the review of 11 December 2026 |
| 2 | Every chapter represents the current implementation | Yes, for the frozen copy of 13 December 2026, 13:56 IST | The pages were being changed by other tools during the work; later changes are not covered |
| 3 | All model metrics come from genuine experimental results | Yes | Read from the result files of the run `final-03` and from the metadata of the bundle; nothing was recomputed by estimation |
| 4 | All diagrams match the implemented architecture | Yes | Drawn from the source code; the use case diagram was corrected after the reload button of the dashboard was found |
| 5 | All screenshots come from the actual application | Yes | Taken from the running frozen copy; cropped only |
| 6 | All charts have meaningful interpretations | Yes | Chapter 20 and Chapter 17 |
| 7 | All external references are genuine | Yes, at the level of bibliographic data | Checked against publisher pages; full texts not read; one entry needs a second look (Table D.2) |
| 8 | All known limitations are disclosed | Yes | Section 24.2 and the chapters it refers to |
| 9 | The installation instructions are accurate | Yes for Windows; not executed for Linux | The start on Windows was carried out several times for this document |
| 10 | No unsupported functionality is presented as completed | Yes | Alert lifecycle, replay of recorded traffic and validation on IIoT devices are marked as not implemented or not done |
| 11 | Technical terminology is consistent | Yes | Window, record, detection, flagged record, suspected intrusion, unclassified anomaly, learned limit; the user interface writes "analyzed" and "suspected attack", which are quoted as they appear |
| 12 | Prose contains no unnecessary dash punctuation | Yes | Section E.5 |
| 13 | The documentation is suitable as a reference for the college report | Yes, subject to Appendix D | Names, college format and the points of Appendix D must be added by the students |

## E.3 Contradictions between project documents and the implementation

The statements of existing project documents that are listed in Table E.3 do not agree with the source code or with the installed state. In every case this documentation follows the implementation. The documents themselves were not changed.

**Table E.3** Contradictions found

| No. | Document | What it states | What the implementation shows |
|---|---|---|---|
| 1 | `README.md`, status table | The bundle `final-02` is installed; held-out results of `final-02` | `backend/models/manifest.json` names the run `final-03`. Another paragraph of the same file already says so |
| 2 | `docs/client-requirements-review.md`, header | "No `final-03` run exists yet"; several statuses refer to `final-02` | `final-03` is installed and evaluated |
| 3 | The same review, dashboard requirement | Model performance metrics were added to the dashboard | The dashboard of the documented copy shows none; they are on the page Model Evaluation |
| 4 | The same review, demonstration requirement | Not met: normal traffic is not recognised as normal | With learned limits, normal simulated traffic is judged normal (Section 14.6) |
| 5 | The same review, simulator behaviour | A port scan is labelled RECON and a UDP flood MALWARE | With `final-03` the documented port scan was named DOS for 88 of 90 windows |
| 6 | `README.md` and `simulator/README.md` | Two buttons, "Start simulated devices" and then "Start capture" | One button "Start test" starts devices, capture and learning |
| 7 | `PROJECT_CONTEXT.md` | "all 73 tests" | 139 tests |
| 8 | `backend/detection/feature_extraction.py`, introductory text | The comparison with the published extractor is still open | A result of that comparison is stored in `results/dataset/feature_parity.json` |
| 9 | `results/dataset/feature_parity.csv` | The column `LLC` of the live extractor is 0 | The present code sets `LLC` equal to `IPv`; the stored comparison predates this correction |
| 10 | `results/metrics/decision_rule.json`, `operating_points.json`, `hard_gate_reference.json`; `results/dataset/live_feature_diagnosis.json` | Results of the runs `final-02` and `final-01` | They lie beside the results of `final-03` and are not marked as earlier results in their file names |
| 11 | `results/metrics/colab_latency.json` and the graph title "Colab CPU inference" | Name Google Colab | The run that exported the bundle recorded a Kaggle input directory |
| 12 | `backend/requirements.txt`, comment | The bundle was exported with Keras 3.15.1 and Python 3.13; Python 3.12 or 3.13 is required | The metadata of the bundle records Keras 3.13.2 for the export. The local environment runs Python 3.11.4 and passes all tests, and `run.ps1` accepts 3.11 to 3.13 |
| 13 | Training notebook, error message of the settings cell | Suggests installing TensorFlow 2.19.1 | The run used TensorFlow 2.21.0 |
| 14 | `README.md` | Live capture on Windows needs an administrator terminal | `docs/live-monitoring.md` records that loopback capture worked without administrator rights on the project laptop |
| 15 | About page and the last line printed by `backend.artifacts` | Start the application with `python -m backend.app` | That command starts the development server; the documented and recommended start is `python -m backend.serve` |
| 16 | Commit message of `cd0c3b0` | "commit the model files" | The three binary model files are excluded by `.gitignore` and are not part of the commit; only the six JSON files of the bundle are tracked |
| 17 | `specs/requirements.md`, `specs/plan.md`, `specs/tasks.md` | Named in the project rules as specification documents | The three files are empty |
| 18 | Title | "Deep Learning Based" in the documentation task | "Deep Learning-Based" in `AGENTS.md`, `README.md` and the About page |

In addition, the folder `backend/models/before-two-stage` holds three files of an earlier bundle, and the project folder holds the bundles of the runs `final-01` and `final-02`. They are not used by the application.

## E.4 Defects and weaknesses found in the application

The preparation of the document brought six findings about the application itself to light. Table E.4 lists them with their evidence and a suggested action.

**Table E.4** Findings in the application

| No. | Finding | Evidence | Suggested action |
|---|---|---|---|
| 1 | The About page is displayed without sidebar and top bar | `frontend/about.html` loads only `common.js`, and `mountShell` is called by the page scripts only; Figure 16.16 | Call `mountShell` for this page |
| 2 | Alerts are raised continuously during the learning period | Bell counter 11 after 25 seconds and 89 at the end of learning in the documented run | Hold back alerts while learning runs |
| 3 | Category names for captured traffic are approximate | 88 of 90 windows of a simulated port scan named DOS | State in the pages; align extractor and training data (Section 24.3) |
| 4 | Windows of an attack are stored late | Windows of the scan stored until 15 seconds after it ended | Faster capture path |
| 5 | The dashboard of the development database shows an anomaly rate near 98 per cent | Old test records | Empty database before a demonstration |
| 6 | The page scripts have no automated tests | Chapter 21 | Browser tests |

These findings were not corrected, because the documentation task did not permit changes to the application.

## E.5 Checks of the document itself

The following checks were run on the chapter and appendix files after writing.

1. **Figures.** The document contains 68 numbered figures: 22 diagrams, 18 graphs of the training run and 28 screenshots. The figures of every chapter are numbered consecutively, every picture file exists, and every figure is referred to by its number in the text.
2. **Tables.** The document contains 99 numbered tables, numbered consecutively within each chapter and appendix, and the list of abbreviations. Every numbered table is referred to by its number in the text.
3. **Equations.** 25 numbered equations.
4. **Dash characters.** No em dash and no en dash occurs in the text. No list uses a dash or an asterisk as a bullet. Hyphens occur inside compound words, in file names, in command lines, in page ranges of references and as minus signs in equations.
5. **References.** All 41 entries of the reference list are cited in the text.
6. **Cross-references.** Every reference to a figure, table, section, chapter or appendix points to an existing number, and every such reference was compared with the title of its target.
7. **Word document.** The Word file was built from the same sources, its tables of contents, figures and tables were updated in Microsoft Word, and the PDF file was exported from it. Pages of the PDF were inspected visually.

## E.6 Limits of this verification

The verification confirms that the documentation agrees with the files of the project and with one run of the application. It does not confirm the correctness of the training run itself beyond what its stored results and the reproduced fixture show, and it cannot confirm statements of the cited literature beyond their abstracts.
