# Chapter 21. Software Testing

## 21.1 Testing methodology

The project was tested on three levels, and this chapter reports only what was actually executed.

1. **Automated tests.** The folder `tests` of the development repository holds 12 test files with 139 test functions written for the standard `unittest` framework of Python. They need no network, no dataset and no browser. Tests of the web application create the Flask application with a temporary database and, where the real models are not the subject, with a small stand-in for the predictor. Tests of the training code build small synthetic datasets and train small models on the processor.
2. **Verification of the installed models.** The installed bundle was loaded on the project laptop and applied to the 31 held-out records that were stored with it during export.
3. **System test in the browser.** The complete application was started and operated through its pages in one documented run (Section 14.6).

All automated tests were executed for this document on 13 December 2026 at 13:24 IST with the command

```
.venv-win\Scripts\python.exe -m unittest discover -s tests -v
```

The run ended with the lines "Ran 139 tests in 325.332s" and "OK". No test failed and none was skipped. The complete output is stored in `evidence/unit-tests-2026-12-13.log`. The test suite is a development tool and is not part of the package delivered to the client; the file names in this chapter refer to the development repository.

## 21.2 Levels of testing

Table 21.1 relates the usual levels of software testing to the tests that exist in the project.

**Table 21.1** Levels of testing and their coverage

| Level | What was tested | How |
|---|---|---|
| Unit testing | Single functions: validation, scaling, the two-stage rule, window formation, feature extraction, learned limits, threshold selection, metrics | Automated tests |
| Integration testing | Routes together with the database and the detection service; capture together with counters and storage | Automated tests with a temporary database |
| Functional testing of the interface | Every group of endpoints with valid and invalid requests | Automated tests through the test client of Flask |
| Model testing | Training, calibration, export and reload on small data; reproduction of the stored records by the installed bundle | Automated tests; verification of Section 21.5 |
| Database testing | Schema, journal mode, upgrade of older databases, counters and grouping queries | Automated tests |
| Interface testing | Pages in a real browser | The documented run; no automated tests of the page scripts exist |
| System testing | Sign-in, upload, monitoring with simulated devices and a simulated attack, alerts, history, dashboard | The documented run |
| Performance testing | Inference time of the models | Measurements of Section 19.10; no load test of the server |

## 21.3 Automated test modules

The automated tests are organised in twelve modules. Table 21.2 lists them with the number of tests and the subject of each.

**Table 21.2** Automated test modules

| File | Tests | Subject |
|---|---|---|
| `tests/test_artifact_import.py` | 6 | Installation of an exported bundle from a folder or archive, checksums, refusal of development runs |
| `tests/test_backend.py` | 15 | Pages and sign-in, lockout, upload, history, dashboard counts, monitoring authorisation, evaluation page data, feature extraction |
| `tests/test_dashboard_overview.py` | 8 | Dashboard scope by source and period, attack events, devices, activity buckets |
| `tests/test_device_monitoring.py` | 19 | Windows per conversation, flushing, capture filter, counters per device, origin of batches, simulator and its interface |
| `tests/test_feature_parity.py` | 5 | Replay of packet files through the extractor and comparison with a reference file |
| `tests/test_inference_rule.py` | 5 | The two-stage rule |
| `tests/test_live_feature_diagnosis.py` | 4 | The script that measures how live windows compare with the training data |
| `tests/test_local_baseline.py` | 13 | Learned limits: learning, persistence, cancel and forget, thresholds per record, effect in monitoring |
| `tests/test_model_development.py` | 38 | Preprocessing, audit, label mapping, division into partitions, training logic, threshold selection, metrics, export and reload |
| `tests/test_notebook_sync.py` | 3 | Agreement of the notebook with the Python modules |
| `tests/test_operating_points.py` | 4 | Re-scoring of stored predictions under the two-stage rule |
| `tests/test_production.py` | 19 | Security headers, cross-site check, sessions, closed registration, command line accounts, upload robustness, cache, database mode, error handling, start-up warnings |
| Total | 139 |  |

## 21.4 Test cases

Table 21.3 lists test cases for the functions named in the requirements of this documentation. Each case refers to the automated test functions that implement it. The column "Actual result" states the outcome of the run of 13 December 2026. A case is marked as passed only because all of its test functions passed in that run.

**Table 21.3** Test cases executed by the automated tests

| ID | Module | Objective | Input | Execution | Expected result | Actual result | Status |
|---|---|---|---|---|---|---|---|
| TC-01 | Authentication | Register, sign in, sign out; protected pages need a session | New user name and password | `test_pages_and_auth_lifecycle` | Redirect without session; 201 on registration; 200 on sign-in; session ends on sign-out | As expected | Passed |
| TC-02 | Authentication | Lockout after repeated failed sign-ins | Wrong password five times | `test_repeated_failed_logins_are_throttled` | Status 401 for each failure, then 429 with a waiting time | As expected | Passed |
| TC-03 | Authentication | Rules for user name and password | Short password; user name with invalid characters | `test_short_password_and_bad_username_rejected` | Status 400 with the rule in the message | As expected | Passed |
| TC-04 | Authentication | Session lifetime of 8 hours or 30 days | Sign-in with and without the remember option | `test_remember_me_extends_the_session_cookie`, `test_server_enforces_each_session_lifetime` | Longer cookie only when remembered; an expired session is refused by the server | As expected | Passed |
| TC-05 | Authentication | Closed registration and accounts from the command line | `IIOT_ALLOW_REGISTRATION=false`; `manage create-user` | `test_registration_can_be_disabled`, `test_manage_cli_creates_an_account_that_can_sign_in` | Registration answers 403; the created account can sign in | As expected | Passed |
| TC-06 | CSV upload | A valid file is predicted, stored and exported | CSV file with all required columns | `test_upload_predicts_stores_and_exports` | Status 201 with counts and preview; rows stored; predictions downloadable | As expected | Passed |
| TC-07 | CSV validation | Invalid files are rejected | No file; wrong extension; missing column; text in a numeric column | `test_upload_rejects_bad_files` | Status 400 with a message; nothing stored | As expected | Passed |
| TC-08 | CSV validation | An invalid value in a late row leaves no partial batch | File whose last rows contain an invalid value | `test_invalid_late_row_leaves_no_partial_batch` | Status 400; no batch and no detection in the database | As expected | Passed |
| TC-09 | Invalid input | Missing, duplicated and non-finite inputs are detected | Records with missing columns, duplicate columns, infinite values | `test_missing_duplicate_and_nonfinite_input`, `test_non_numeric_value_masks_are_distinct` | Error naming the reason; the four reasons are told apart | As expected | Passed |
| TC-10 | CSV upload | Large uploads keep only the preview in memory | File with more rows than the preview | `test_upload_keeps_only_the_preview_in_memory_but_stores_every_row` | Preview limited to 100 rows; every row stored | As expected | Passed |
| TC-11 | Model loading | Installation of a bundle and detection of a damaged file | Bundle folder, bundle archive, bundle with a changed file | `test_directory_install_flattens_bundle_and_results`, `test_zip_install_extracts_models_and_results_only`, `test_checksum_mismatch_stops_installation` | Files installed; a checksum mismatch stops the installation | As expected | Passed |
| TC-12 | Model loading | Training, export and reload of small models on the processor | Small synthetic dataset | `test_train_calibrate_evaluate_export_and_reload`, `test_untrained_models_evaluate_export_and_reload_on_cpu` | Bundle written, reloaded and its fixture reproduced | As expected | Passed |
| TC-13 | Model loading | The installed bundle reproduces its stored held-out records | Bundle `final-03` and its 31 fixture records | Bundle loaded with the predictor of the application on 13 December 2026 and compared with the stored expectations | Same category and status for 31 of 31 records; errors within the stored tolerance | 31 of 31 reproduced; largest relative difference of the error 0.000012 | Passed |
| TC-14 | Anomaly detection | Records judged normal never reach the classifier | Batch with errors below the threshold | `test_rows_the_autoencoder_calls_normal_never_reach_the_ann` | Classifier not called; category BENIGN; no confidence | As expected | Passed |
| TC-15 | Anomaly detection | An error equal to the threshold is normal | Record whose error equals the threshold | `test_an_error_equal_to_the_threshold_is_normal` | Status NORMAL | As expected | Passed |
| TC-16 | Anomaly detection | The threshold objective counts every attack category equally | Synthetic errors with a small and a large attack category | `test_balanced_threshold_counts_every_attack_category_equally` | The selected threshold is not dominated by the large category | As expected | Passed |
| TC-17 | ANN classification | Only anomalous records are classified | Mixed batch | `test_only_anomalous_rows_are_classified` | The classifier receives exactly the anomalous records | As expected | Passed |
| TC-18 | ANN classification | Original labels map onto the eight categories | The 34 labels | `test_original_labels_map_onto_the_eight_categories`, `test_label_mapping_is_explicit` | Every label has exactly one category; sums of probabilities are correct | As expected | Passed |
| TC-19 | ANN classification | Class-balanced sampling follows the balance setting | Class counts and balance values | `test_class_sampling_shares_follow_the_balance_setting` | Shares follow equation 9.3 | As expected | Passed |
| TC-20 | Network capture | Capture needs explicit authorisation | Start request without the authorisation setting | `test_monitoring_requires_explicit_authorization` | Status 403; no capture started | As expected | Passed |
| TC-21 | Network capture | An unknown interface is rejected | Start request with a wrong interface name | `test_monitoring_rejects_unknown_interface` | Status 400 with the available names | As expected | Passed |
| TC-22 | Network capture | Interleaved devices get their own windows | Packets of several address pairs in mixed order | `test_interleaved_devices_get_their_own_windows`, `test_a_reply_is_attributed_to_the_device_that_started_the_conversation` | One window per pair; source is the device that started the conversation | As expected | Passed |
| TC-23 | Connection handling | Quiet devices are flushed and the number of conversations is bounded | Few packets followed by silence; more than the maximum of conversations | `test_quiet_devices_are_flushed_after_the_time_limit`, `test_conversation_limit_emits_before_forgetting` | Partial window emitted after the time limit; oldest conversation emitted before it is forgotten | As expected | Passed |
| TC-24 | Network capture | The port of the application is left out of the capture | Port number of the server | `test_the_dashboards_own_port_is_left_out_of_the_capture` | Capture filter excludes the port | As expected | Passed |
| TC-25 | Connection handling | A stop request that races the start still stops the capture | Stop immediately after start | `test_capture_is_stopped_when_stop_races_start` | No capture thread keeps running | As expected | Passed |
| TC-26 | Feature extraction | Window features are finite and ordered as the schema | Window of parsed packets; schema with an unknown name | `test_window_features_are_finite_and_schema_ordered`, `test_missing_schema_feature_is_reported` | All values finite and in saved order; a missing name raises an error | As expected | Passed |
| TC-27 | Test environment | Simulator is confined to loopback and attacks stop by themselves | Non-loopback address; unknown attack; short attack | `test_only_loopback_addresses_are_accepted`, `test_attacks_are_validated_before_any_traffic_is_sent`, `test_devices_send_traffic_and_an_attack_stops_by_itself` | Other addresses refused; invalid attacks refused before traffic; attack ends at its time | As expected | Passed |
| TC-28 | Learned limits | Limits per conversation, never below the bundle threshold, tied to the model | Scores of a learning period | `test_each_conversation_gets_its_own_limit_above_its_normal_scores`, `test_a_limit_is_never_below_the_bundle_threshold`, `test_limits_survive_a_restart_but_not_another_model` | Limit equals equation 13.2; kept after restart; ignored for another model | As expected | Passed |
| TC-29 | Learned limits | Normal traffic is normal after learning and an attack still stands out | Simulated scores before and after learning | `test_normal_traffic_is_normal_after_learning_and_an_attack_still_stands_out` | Learned pair judged normal; higher error flagged | As expected | Passed |
| TC-30 | Dashboard updates | Every figure follows the selected source and period | Records of several sources and times | `test_every_figure_follows_the_selected_source`, `test_every_figure_follows_the_selected_period` | All counters, charts and lists change with the selection | As expected | Passed |
| TC-31 | Dashboard updates | Attack events group records by device, category and time | Attack records with gaps below and above 60 seconds | `test_attack_events_group_records_by_device_attack_type_and_time` | Number of events as defined in Table 17.2 | As expected | Passed |
| TC-32 | Dashboard updates | Cached figures refresh after any write | Insert of a detection between two requests | `test_dashboard_cache_refreshes_after_any_write` | The second answer contains the new record | As expected | Passed |
| TC-33 | Dashboard updates | Counts of normal, anomalous and attack records | Stored records of each outcome | `test_summary_counts_normal_anomalous_and_attack_records`, `test_dashboard_counts_anomaly_outcomes_and_buckets_prediction_hours` | Counts as defined in Chapter 17 | As expected | Passed |
| TC-34 | History retrieval | Filters and CSV export of the history | Stored detections; filter by category and status | `test_history_filters_and_csv_export_headers` | Filtered list; export with the documented columns | As expected | Passed |
| TC-35 | History retrieval | Monitoring panels ignore uploaded files | Stored CSV batch | `test_monitoring_panels_ignore_uploaded_csv_batches` | No CSV record appears as captured traffic | As expected | Passed |
| TC-36 | Security | Security headers, cross-site check and error messages | Requests with foreign origin; forced internal error | `test_security_headers_and_csp_hash_match_inline_script`, `test_cross_origin_writes_are_refused`, `test_unexpected_errors_do_not_leak_details` | Headers present; status 403 for foreign origin; no internal detail in the answer | As expected | Passed |
| TC-37 | Evaluation | Missing result files are reported, not replaced | Empty results folder | `test_evaluation_reports_missing_outputs_without_inventing_metrics` | List of missing files; no metric values | As expected | Passed |
| TC-38 | Database | Write-ahead logging and upgrade of older databases | Database created by an earlier version | `test_database_uses_write_ahead_logging`, `test_existing_database_gains_the_origin_column`, `test_older_databases_gain_the_overview_index` | Journal mode WAL; missing column and index added | As expected | Passed |
| TC-39 | Training code | The notebook agrees with the Python modules | Notebook file and modules | `test_every_code_cell_is_valid_python`, `test_shared_definitions_match_the_python_modules` | Every code cell is valid; shared definitions are identical | As expected | Passed |

The 39 cases refer to 59 of the 139 test functions. The remaining functions test further details of the same modules and all passed.

## 21.5 Verification of the installed bundle

Test case TC-13 deserves a separate remark, because it concerns the real models and not stand-ins. During export the notebook stores 31 records of the test partition together with the outputs that the models produced for them in the cloud. For this document the bundle was loaded with the class `Predictor` of the application on the project laptop and applied to the same 31 records. Category and detection status agreed for all 31 records, and the largest relative difference of a reconstruction error was 0.000012, inside the tolerance of 0.0001 stored with the fixture. The models therefore behave on the local processor as they did where they were trained. The result is stored in `evidence/worked-examples-final-03.json`.

## 21.6 System test: the documented run

Table 21.4 records the twelve system test cases of the run of the test environment on 13 December 2026.

**Table 21.4** System test cases of the documented run of 13 December 2026

| ID | Module | Objective | Input | Execution | Expected result | Actual result | Status |
|---|---|---|---|---|---|---|---|
| ST-01 | Interface | Sign in through the page | Account `report_docs` | Sign-in request sent from the sign-in page | Dashboard opens | Status 200; dashboard displayed (Figure 16.3) | Passed |
| ST-02 | Offline prediction | Upload of a compatible file | `sample-upload-31-held-out-records.csv` | File chosen on the upload page, "Upload and predict" pressed | 31 rows predicted and listed | 31 rows; 2 normal, 29 anomalous, 27 predicted attacks; 0.47 s (Figure 16.10) | Passed |
| ST-03 | History retrieval | List and inspect stored records | Records of ST-02 | Detection page opened, one row selected | Row evidence shown | Panel with error, threshold, confidence and class probabilities (Figure 16.6) | Passed |
| ST-04 | Evaluation page | Stored results and graphs are shown | Result files of `final-03` | Evaluation page opened | Two tables and all graphs | Tables and 18 graphs loaded (Figures 16.13 and 16.14) | Passed |
| ST-05 | Network capture | Start of the test environment | Source "Test environment" | "Start test" pressed | Devices, capture and learning start | "Learning normal traffic" shown 0.5 s after the press | Passed |
| ST-06 | Anomaly detection | Normal traffic is judged normal after learning | Traffic of four simulated devices | Wait for the end of learning, then observe | Windows judged normal | Latest 60 windows all normal after 54 s; 221 of 223 stored windows normal | Passed |
| ST-07 | Anomaly detection | A simulated attack is flagged | Port scan for 15 seconds | "Port scan" pressed | Windows of the attacker flagged | 90 of 90 windows flagged; category DOS for 88 of them | Passed for detection; category approximate |
| ST-08 | Alert generation | New anomalies raise banner, toast and notification | Windows of ST-07 | Page observed during the scan; bell opened | Three kinds of notification | Banner, toast and notification list shown (Figure 18.1) | Passed |
| ST-09 | Connection handling | Stop of the capture | Running test | "Stop test" pressed | Capture and devices stop; charts kept | Card "Stopped"; charts held; no error reported by the server | Passed |
| ST-10 | Dashboard updates | Dashboard reflects the new records and the source filter | Records of the run | Dashboard opened, source "Simulated" selected | Counts include the run | 11,210 simulated records, the scan in the alert list (Figures 17.1 and 17.2) | Passed |
| ST-11 | Interface | Every page offers the navigation | All six protected pages | Each page opened | Sidebar and top bar on every page | The About page shows neither (Figure 16.16) | Failed |
| ST-12 | Interface | No script errors in the browser | The whole run | Browser console recorded | No error | None in the run; one message in a later pass came from an overlay of the browser itself | Passed |

The run was driven through the controls of the pages in the browser Microsoft Edge, and its states were recorded automatically; the record is stored in `evidence/test-environment-run-2026-12-13.json`. Test case ST-11 failed and documents the defect of the About page (Section 15.2). Test case ST-07 passed for the detection and showed that the category name was approximate (Section 14.7).

## 21.7 Tests pending verification

Nine tests were not executed for this document. Table 21.5 lists them with the reason, and their status is pending verification.

**Table 21.5** Tests that were not executed for this document

| ID | Module | Objective | Reason | Status |
|---|---|---|---|---|
| PV-01 | Network capture | Capture on Linux with `run.sh` | Not executed for this document | Pending verification |
| PV-02 | Network capture | Capture in an authorised IIoT test network with physical devices and replayed attacks | Not executed; required by the client document | Pending verification |
| PV-03 | Test environment | UDP flood and connection flood through the page | Executed in the acceptance run of 13 December 2026 that is recorded in `docs/live-feature-diagnosis.md`; not repeated for this document | Pending verification |
| PV-04 | CSV upload | File at the limits of 64 MB and 200,000 rows on the project laptop | Not executed | Pending verification |
| PV-05 | System | Several users at the same time | Not executed | Pending verification |
| PV-06 | Deployment | Operation behind an HTTPS reverse proxy | Not executed | Pending verification |
| PV-07 | Interface | Other browsers than Edge and Chrome; small screens | Not executed for this document | Pending verification |
| PV-08 | System | Capture over several hours: stability and memory | Not executed | Pending verification |
| PV-09 | Feature extraction | Repetition of the comparison with the published extractor using the present code | Not executed; the stored result predates later corrections | Pending verification |

## 21.8 Assessment

The automated tests cover the logic of the application thoroughly, including the cases that matter most for the integrity of the results: the two-stage rule, the handling of invalid input, the prevention of half-stored batches and the refusal to invent missing results. Three gaps remain. The scripts of the pages have no automated tests, which is how the defect of the About page stayed unnoticed. The capture itself is tested with prepared packet records and not with a real adapter, so the dependence on the capture driver is covered by the documented run only. No test addresses the behaviour under heavy traffic, where the acceptance run observed that the capture falls behind.
