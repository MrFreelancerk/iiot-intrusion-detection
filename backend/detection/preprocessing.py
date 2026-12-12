"""Validation and train/inference preprocessing shared by the CSV workflow."""

from collections.abc import Mapping

import numpy as np
import pandas as pd


def align_features(frame, names):
    duplicates = set(frame.columns[frame.columns.duplicated()]) & set(names)
    missing = set(names) - set(frame.columns)
    if duplicates or missing:
        raise ValueError(f"Missing required columns: {sorted(missing)}; duplicates: {sorted(duplicates)}")
    return frame.loc[:, list(names)]


def numeric_features(frame, names):
    """Return float32 values and per-cell masks for the mutually exclusive error reasons."""
    aligned = align_features(frame, names)
    missing_tokens = ("", "NaN", "nan", "NA", "N/A", "NULL", "null", "None", "<NA>")
    missing = aligned.isna().to_numpy() | aligned.isin(missing_tokens).to_numpy()
    parsed = aligned.apply(pd.to_numeric, errors="coerce").to_numpy(dtype=np.float64, na_value=np.nan)
    with np.errstate(over="ignore", under="ignore"):
        values = parsed.astype("<f4")
    reasons = {
        "missing": missing,
        "non_numeric": np.isnan(parsed) & ~missing,
        "infinite": np.isinf(parsed),
        "float32_overflow": np.isfinite(parsed) & ~np.isfinite(values),
    }
    # Canonicalize signed zero for duplicate detection.
    values[values == 0] = 0
    return values, reasons


# How raw feature values are prepared before the fitted StandardScaler.
#   "standard"              values go to the scaler unchanged (runs up to final-02).
#   "signed_log1p_standard" each value x becomes sign(x) * log(1 + |x|) first.
# The CICIoT2023 features are heavy-tailed: a few records carry rates, sizes and
# durations hundreds of standard deviations above the rest. Standardizing them
# directly squeezes ordinary traffic into a sliver around zero, where a small
# network cannot tell benign flows from low-rate attacks. The log step spreads
# ordinary values out and pulls the extremes in. It is monotonic, needs no fitted
# parameters and is defined for every real number, so training and inference
# cannot drift apart. The name is saved in feature_schema.json with each bundle.
FEATURE_TRANSFORMS = ("standard", "signed_log1p_standard")


def compress_features(values, transform="standard"):
    """Apply the bundle's feature transform; the result goes to the scaler."""
    if transform == "standard":
        return values
    if transform == "signed_log1p_standard":
        wide = np.asarray(values, dtype=np.float64)
        return np.sign(wide) * np.log1p(np.abs(wide))
    raise ValueError(f"Unsupported feature transform: {transform!r}")


def scale_features(values, scaler, transform="standard"):
    with np.errstate(over="ignore", invalid="ignore"):
        scaled = scaler.transform(compress_features(values, transform)).astype(np.float32, copy=False)
    if not np.isfinite(scaled).all():
        raise ValueError("StandardScaler produced non-finite features.")
    return scaled


class Preprocessor:
    def __init__(self, names, scaler, transform="standard"):
        self.names = tuple(names)
        self.scaler = scaler
        self.transform_name = transform
        if transform not in FEATURE_TRANSFORMS:
            raise ValueError(f"Unsupported feature transform: {transform!r}")
        if (not self.names or len(set(self.names)) != len(self.names)
                or scaler.n_features_in_ != len(self.names)):
            raise ValueError("Feature schema and fitted scaler are incompatible.")

    def transform(self, records):
        if isinstance(records, Mapping):
            records = pd.DataFrame([records])
        elif not isinstance(records, pd.DataFrame):
            records = pd.DataFrame(list(records))
        if len(records) == 0:
            raise ValueError("Provide at least one record.")
        values, reasons = numeric_features(records, self.names)
        for reason, mask in reasons.items():
            if mask.any():
                row, col = np.argwhere(mask)[0]
                raise ValueError(f"{reason} value at row position {row}, feature {self.names[col]!r}")
        return scale_features(values, self.scaler, self.transform_name)
