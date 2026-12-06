# Project Constitution

## 1. Simplicity
- Prefer simple, readable and maintainable implementations.
- Avoid unnecessary dependencies and architectural complexity.
- Ensure students can understand and explain the implementation.

## 2. Specification-First Development
- Every feature must have a defined specification before implementation.
- Every feature must have measurable acceptance criteria.
- Do not introduce unapproved requirements.

## 3. Scientific Integrity
- Never fabricate predictions, training results, graphs or evaluation metrics.
- Prevent data leakage between training, validation and testing.
- Document experimental configurations and limitations.
- Do not guarantee model accuracy without experimental evidence.

## 4. Data Consistency
- Maintain consistent feature definitions, names, order and preprocessing.
- Reuse fitted preprocessing artifacts during inference.
- Validate compatibility between offline and live network features.

## 5. Hardware Constraints
- Perform computationally expensive model training in Google Colab.
- Perform application development and CPU-based inference locally.
- Use memory-efficient data processing.
- The final application must not depend on an active Colab session.

## 6. Security and Privacy
- Capture network traffic only in authorized environments.
- Store passwords securely using password hashing.
- Never hardcode credentials or secrets.
- Collect only necessary network information.

## 7. Testing and Verification
- Verify each module independently before integration.
- Do not mark tasks complete without supporting test results.
- Never represent CSV simulation as live network capture.

## 8. Student Accessibility
- Use descriptive file and function names.
- Explain important technical decisions.
- Provide reproducible training notebooks and execution instructions.
- Ensure the final demonstration is easy to reproduce.

## 9. Development Discipline
- Implement one clearly defined task at a time.
- Document unresolved blockers and assumptions.
- Prioritize functional correctness over visual polish.
- Avoid unrelated changes during implementation.

## 10. Change Management
- Record significant changes to approved specifications.
- Review the impact of changes before implementation.
- Never silently override established project principles.

## 11. Feasibility-First Development
- Validate high-risk technical requirements before developing dependent components.
- Prioritize live packet capture and feature extraction compatibility.
- Do not introduce workarounds that misrepresent actual system capabilities.

## 12. Reproducibility
- Maintain consistent training and inference dependencies.
- Record dataset versions, feature definitions and experimental configurations.
- Ensure trained model artifacts can be transferred from Google Colab and executed locally.

## 13. Academic Integrity
- Ensure students can understand, reproduce and explain the implementation.
- Clearly distinguish actual experimental results from illustrative examples.
- Document technical limitations and comply with institutional academic requirements.
