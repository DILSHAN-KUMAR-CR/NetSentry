# Local review and manual GitHub upload
The five original local commits retain the project history. The portable Git bundle included in the delivery also groups the final working-tree changes into two reviewable commits. The bundle is built from a separate local packaging checkout. The original checkout keeps its branch and history. The package contains source, tests, CI files, synthetic input, diagrams, screenshots and verification results. Credentials and deployment state stay in the lab.

## Recommended order
1. Product requirements, architectural decisions and verification plan.
2. Relational schema, bounded decoding, queue and detection engine.
3. Authentication, investigation workflows, optional enrichment and reports.
4. Responsive console, Compose packaging and regression tests.
5. Resource and privacy boundaries, unit and browser tests, screenshots and operating guidance.
6. Per-packet header inspection, migration and multi-alert incident linking.
7. Final acceptance results, performance measurements, installation guide and remaining limitations.

To inspect the exact packaged commits locally, run `git bundle list-heads NetSentry-history.bundle`. From an empty destination use `git clone -b main NetSentry-history.bundle NetSentry` and then `git -C NetSentry log --reverse --oneline`. The bundle is a local file. For a fresh source-only checkout the ZIP also includes the project tree directly. The owner controls any future GitHub upload.
