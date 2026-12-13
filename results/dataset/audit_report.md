# CICIoT2023 dataset audit

Run `final-03` (development mode: False)

Input directory: `/kaggle/input/datasets/himadri07/ciciot2023`.

Found 3 CSV files, 2,319,327,087 bytes and 7,845,673 rows.

Invalid feature rows: 0. Duplicate rows beyond the first: 2,387,484. Conflicting vectors: 18,982 (126,912 rows, all excluded).

Exact equality on the finite parsed float32 vectors of the 25 model features after signed zero normalization; other CSV columns are not compared. Includes cross-file matches. Excludes invalid rows and near matches. Conflicts use original labels, even within one canonical category.

Unknown labels: []. Missing categories: [].

Keep all approved features. Review constants and scale differences in the feature report. Discard invalid rows and all copies of label-conflicting vectors, deduplicate the rest and fit the scaler on training only. Review class coverage after cleaning.

[CICIoT2023 dataset documentation](https://www.unb.ca/cic/datasets/iotdataset-2023.html)
