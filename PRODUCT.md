# Security Event Detection & Correlation Engine

## Purpose
A solo learning and portfolio project that turns simulated security logs into explainable incident timelines. The developer knows Python and has no strict deadline.

## Platform and stack
User-approved: local web application, Python, FastAPI, SQLite, pytest, plain HTML/CSS/JavaScript. One analyst, localhost, no login system in the initial version. Use simulated data only.

## Workflow
Build one working slice at a time: explain, implement, run, inspect, and test an edge case. Prioritize understanding over delivery speed.

## Agreed scope
Validated JSON ingestion, normalization for two simulated sources, duplicate handling, filtered search, configurable correlation, scores and explanations, ordered incident timelines, persisted confirmed/benign decisions and analyst notes, manual rule tuning, labelled evaluation, tests and documentation.

## Detection
Initial rule: at least five authentication failures, then successful authentication, then a privileged action, within 15 minutes for the same user and client. Threshold and window are configurable. Document limitations around shared addresses and changing clients.

## Evaluation
Separate labelled synthetic test corpus; report recall, precision, false-positive rate, and missed cases. Synthetic results are not production performance estimates.

## Delivery sequence
1. Ingestion, persistence, search, and normalization tests.
2. Configurable detection and edge-case tests.
3. Incident persistence, timelines, and triage.
4. Analyst dashboard.
5. Separate evaluation corpus and reproducible project demonstration.

## Current implementation
Ingestion, search, correlation, analyst dashboard, and saved review decisions are implemented. The home route is the dashboard; `/docs` remains a developer tool. Detection runs against all stored logs under the current saved rule. Evaluation uses a separate, fixed 12-scenario synthetic benchmark with labelled outcomes, confusion counts, recall, precision, false-positive rate, downloadable reports, and a CLI. It was authored after the initial rule, so it is not a blind holdout or evidence of production accuracy.

The simulation phase adds two mounted toy service applications (authentication and business API), current-time event emission through the real ingestion endpoint, short-lived simulator sessions, unique per-run accounts, and routine/attack/failed-guessing scenarios. Dashboard and CLI controls expose request traces, delivered events, rule snapshots, and links to investigate. Internal service traffic uses HTTPX ASGI transport in one process; the CLI uses localhost HTTP. Partial failures preserve previously delivered logs. This remains a small local teaching application, not a deployed SOC service.
