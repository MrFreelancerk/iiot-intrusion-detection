# AGENTS.md

## Project Overview

Deep Learning-Based Anomaly Detection and Intrusion Identification in IIoT Networks.

This is an academic project intended for final-year students. Prioritize correctness, simplicity, reproducibility and readability.

## Mandatory Reading

Before implementing any task, read:

- `specs/constitution.md`
- `specs/architecture.md`
- The relevant feature specification.
- The corresponding task document, if available.

## Development Rules

- Follow specification-driven development.
- Preserve the approved folder structure.
- Do not change the technology stack without approval.
- Implement only the requested scope.
- Inspect existing code before creating new files.
- Reuse existing functionality instead of duplicating it.
- Avoid unnecessary dependencies and abstractions.
- Use descriptive variable, function and file names.
- Explain significant technical decisions.

## Hardware Constraints

- Perform model training in Google Colab.
- Do not execute expensive training on the local laptop.
- Ensure trained models support local CPU inference.
- Use memory-efficient data processing.

## Scientific Integrity

- Never fabricate predictions, metrics, graphs or training results.
- Prevent data leakage.
- Preserve consistent feature definitions and preprocessing.
- Clearly distinguish implemented functionality from verified functionality.
- Never represent simulated CSV predictions as live network capture.

## Security

- Capture traffic only in authorized environments.
- Never hardcode secrets or credentials.
- Do not commit datasets, packet captures or large model artifacts.

## Specification Conflicts

If a specification is incomplete, contradictory or technically infeasible:

1. Identify the issue.
2. Explain its impact.
3. Propose a solution.
4. Obtain approval before changing the affected requirement.

## Verification

- Test each implemented module.
- Verify against its acceptance criteria.
- Do not mark untested functionality as complete.
- Preserve existing working functionality.

## Completion Report

After each implementation task, report:

1. Files created or modified.
2. Requirements implemented.
3. Technical decisions made.
4. Tests executed and results.
5. Unverified functionality.
6. Remaining blockers.
7. Recommended next task.