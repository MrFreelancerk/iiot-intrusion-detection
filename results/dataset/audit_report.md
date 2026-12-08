# CICIoT2023 dataset audit

Run `final-01` (development mode: False)

Input directory: `/kaggle/input/datasets/himadri07/ciciot2023`.

Found 3 CSV files, 2,319,327,087 bytes and 7,845,673 rows.

Invalid feature rows: 0. Duplicate rows beyond the first: 2,273,118. Conflicting vectors: 0.

Exact equality on finite parsed float32 vectors after signed zero normalization. Includes cross-file matches. Excludes invalid rows and near matches. Conflicts use original labels, even within one canonical category.

Unknown labels: []. Missing categories: [].

Keep all approved features. Review constants and scale differences in the feature report. Discard invalid rows and all copies of label-conflicting vectors, deduplicate the rest and fit the scaler on training only. Review class coverage after cleaning.

[CICIoT2023 dataset documentation](https://www.unb.ca/cic/datasets/iotdataset-2023.html)
