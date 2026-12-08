# M01 — Dataset Audit

## Objective
Understand the CICIoT2023 dataset before making preprocessing and model training decisions.

## Functional Requirements

### FR-DATA-001 — Dataset Discovery
Identify dataset files, file sizes, row counts and column names.

### FR-DATA-002 — Schema Validation
Verify the presence of 46 expected input features and the label column.

### FR-DATA-003 — Data Quality
Identify missing values, infinite values, invalid data types, constant features and duplicate records.

### FR-DATA-004 — Class Distribution
Identify all unique labels, their frequencies and percentage distributions.

### FR-DATA-005 — Feature Analysis
Generate descriptive statistics and identify potential scaling requirements.

### FR-DATA-006 — Audit Report
Generate a structured report containing actual findings and recommended preprocessing decisions.

## Constraints
- Do not modify the original dataset.
- Do not train models.
- Use memory-efficient processing.
- Avoid unnecessary local memory consumption.
- Do not remove features or balance classes without evidence.

## Acceptance Criteria
- All dataset files are identified.
- Dataset schema is verified.
- Data quality issues are documented.
- Class distribution is calculated.
- Feature statistics are generated.
- Recommendations are supported by actual findings.

## Expected Outputs
- Dataset audit notebook or Python script.
- Dataset audit report.
- Class distribution graph.
- Feature statistics report.
