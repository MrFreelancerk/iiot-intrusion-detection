# Model development tasks

Run the tasks in the order below. “Implemented” means code is available. Acceptance on CICIoT2023 requires evidence from the real run.

| Task | Requirements | Dependencies | Acceptance criteria |
|---|---|---|---|
| M01 Define the offline dataset contract and audit | DATA-001–003 | Official dataset documentation and the available CSVs | List and fingerprint every file, validate the 46-feature schema, report observed original labels and feature quality, count valid duplicate vectors and conflicting labels, and write the five audit outputs. Report unknown labels and absent categories before preprocessing. |
| M02 Clean, split and scale | PRE-001–005 | M01 audit with supported labels | Exclude invalid rows and all conflicting vectors, retain one representative of each other vector, and persist a seed-42 split targeting 70/15/15 with provenance and all eight classes. Use a group-isolated split if verified capture/session IDs are available. Fit StandardScaler on training only. Persist bounded-load arrays and record counts, weights and data policies. |
| M03 Train and calibrate the autoencoder | AE, AE-002 | M02 | Train and monitor reconstruction on benign train and validation rows respectively. Save the best checkpoint and history. Select a finite threshold on full labeled validation data, document the selection and freeze the threshold. It is the stage-1 decision the application compares against (two-stage rule, `specs/model-development.md` §19); record the other measured candidates beside it. |
| M04 Train the ANN | ANN | M02 | Train the specified eight-class ANN, preserve class order, use documented training-only weights and save the best checkpoint and actual history. |
| M05 Implement shared CPU inference | HYB | M02–M04 artifact contract | Load and validate one bundle per predictor, align required inputs, reject invalid records, apply the two-stage rule (autoencoder decides normal or anomaly; the ANN runs on anomalies only), and verify the contract with single/batch tests, including one that proves the ANN receives the anomalous rows and no others. |
| M06 Evaluate held-out records | EVAL | M02–M05 | Evaluate all three systems on identical held-out rows. Generate metrics, numerical plot values, graphs, prediction CSV and warmed latency measurements. Declare unavailable AUC values and overlap limitations. |
| M07 Export and reload | EXPORT | M06 | Verify a fixed held-out fixture against reloaded models, package a checksummed manifest with metadata and transfer the artifacts. Run the same fixture and separate latency measurements on the local CPU. |
| M08 Document and verify | Notebook execution contract, section 12 | M01–M07 | The standalone `CICIoT2023_Colab_Training.ipynb` runs every stage in order with stated prerequisites and persistent outputs. Document exact steps, recovery, development mode, actual local tests and real-data acceptance status. |
| Live compatibility investigation | Section 11 | Published extractor methodology and suitable paired PCAP/CSV evidence | Document the published feature meanings and aggregation limitations. Full compatibility requires paired evidence and a reproducible label-independent extraction policy. Keep this gate open independently of the offline experiment. |

## Decisions and evidence gates

- Retain all 46 approved features. Validate observed label spellings and class support at runtime. Alternative client display names require approval.
- Use the merged-CSV fallback for the supplied train, validation and test CSVs, whose headers contain no capture/session IDs. If a verified capture/session column becomes available, use the group-isolated option. Keep the original file and row provenance.
- Real-data acceptance requires access to the CSVs and Colab. Live verification additionally requires authorized paired PCAP/CSV and extractor evidence. If those inputs reveal an incompatible schema, missing classes or a required feature change, stop the affected stage and seek approval for a revised requirement.
