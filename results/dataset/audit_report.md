# CICIoT2023 dataset audit

Run `final-04` (development mode: False)

Input directory: `/kaggle/input/datasets/madhavmalhotra/unb-cic-iot-dataset`.

Found 169 CSV files, 13,754,161,509 bytes and 46,686,579 rows.

Invalid feature rows: 0. Duplicate rows beyond the first: 19,450,052. Conflicting vectors: 179,940 (1,351,719 rows, all excluded).

Exact equality on the finite parsed float32 vectors of the 25 model features after signed zero normalization; other CSV columns are not compared. Includes cross-file matches. Excludes invalid rows and near matches. Conflicts use original labels, even within one canonical category.

Unknown labels: []. Missing categories: [].

Keep all approved features. Review constants and scale differences in the feature report. Discard invalid rows and all copies of label-conflicting vectors, deduplicate the rest and fit the scaler on training only. Review class coverage after cleaning.

[CICIoT2023 dataset documentation](https://www.unb.ca/cic/datasets/iotdataset-2023.html)
