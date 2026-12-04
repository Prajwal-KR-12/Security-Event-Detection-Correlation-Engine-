# Security Event Detection & Correlation Engine

A local learning project built incrementally with Python, FastAPI, and SQLite.

**Current slice:** an analyst dashboard with ingestion, normalization, search, configurable correlation, grouped incident timelines, saved review decisions, a labelled synthetic evaluation benchmark, and an end-to-end scenario runner backed by two simulated applications.

## Run (PowerShell, Python 3.11+)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1
```

Open http://127.0.0.1:8000 for the dashboard. Developer API documentation remains at `/docs`. SQLite data persists in `data/security.sqlite3`. Set `SECURITY_DB_PATH` to choose another file.

In another PowerShell terminal:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/events -ContentType 'application/json' -Body (Get-Content -Raw samples/auth.json)
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/events -ContentType 'application/json' -Body (Get-Content -Raw samples/api.json)
Invoke-RestMethod 'http://127.0.0.1:8000/api/events?user=maya.chen'
```

Repeat the first request: it reports two duplicates and inserts zero records.

## Test

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

## Slice 1: understand the path

`JSON request → validation → normalization → SQLite transaction → search response`

1. **Validation:** every event requires a timezone-aware timestamp, user, client, and supported kind. A bad event rejects the entire batch before database writes. Requests are limited to 2 MB and 1,000 events.
2. **Normalization:** `engine.normalize` maps `time/username/ip/event_type` to `timestamp/user/client/kind`. Every timestamp becomes UTC with fixed microsecond precision, making text ordering consistent. Supported kinds: `auth_failure`, `auth_success`, `privileged_action`, `api_access`, `account_change`. Source adapters are field aliases at this stage, not vendor-specific parsers.
3. **Deduplication:** a SHA-256 fingerprint of normalized fields becomes the event ID. A primary-key conflict skips an identical event. This intentionally collapses completely identical records, even if a source emitted them separately; real integrations should supply stable source event IDs. Unknown input fields are discarded.
4. **Persistence:** a batch runs in one SQLite transaction. SQL filter values use placeholders rather than string interpolation.
5. **Search:** `GET /api/events` supports exact `user`, `client`, `kind`, inclusive ISO `start/end` timestamps, `limit` (1–500) and `offset`. It returns the total matching count and newest events first. Result limits are not total dataset limits.

The source simulator declares the event kind; privilege classification is not inferred from arbitrary URL text. Client is a source-provided identifier and is not verified as an IP address in this slice.

## Exercise

In `/docs`, insert the authentication sample twice. Predict `inserted` and `duplicates` on the second attempt. Next, submit a two-event batch with one invalid timestamp. Search again: why should the total remain unchanged? Finally, search the same instant using `Z` and `+05:30` representations.

## Local development boundary

Use simulated logs and bind to localhost. Authentication, retention, production deployment, and tamper-evident audit storage are outside the current slice. Do not expose this API to a network or store real credentials in event actions.

## Slice 2: detection and investigation

1. Open the dashboard and select **Load demo events**. This adds two suspicious sequences and a benign password-mistake sequence; it never deletes your logs. Repeated loads skip duplicates.
2. Select an incident in the queue. Review its reason, rule ID, and chronological evidence. All displayed event times are UTC; search time inputs use your computer's local timezone.
3. Write an analyst note, select open/confirmed/benign, and save the review. Decisions persist across restarts. Benign feedback does not automatically tune or suppress detections.
4. In **Detection rule**, change the failure threshold to 8 and save. Neither demo attack reaches that threshold, so the queue becomes empty. Restore 5 to bring them back; saved reviews return too.
5. Use **Event explorer** for exact identity/type filters and time boundaries, or **Import logs** for a JSON file or pasted array.

### How correlation works

`all stored events → group by (user, client) → sort by timestamp → inspect privileged actions → search preceding window for failures then success → incident`

The window includes its start and excludes the privileged action timestamp when looking for preceding evidence. All failures must precede a successful login, which must precede the action. Equal timestamps do not establish a sequence. Events used by one incident are consumed within that scan so the same login evidence does not raise repeated alerts for subsequent privileged actions.

The score is a transparent heuristic: `min(100, 70 + 3 × matching failures)`. Scores 90+ are critical; others are high. This is not a calibrated probability. The detector reads source-assigned event kinds rather than inferring privilege from arbitrary action text.

Incidents are computed from the current rule on refresh/import. Rule configuration and analyst decisions are stored in SQLite. Changing a rule can change or remove a match; incident IDs are based on rule ID and triggering action. This learning version does not retain historical rule snapshots, audit review changes, or process large datasets incrementally. It scans all local events in memory.

### API additions

- `GET /api/incidents`: current matches, rule, and stored event count.
- `GET /api/rule`, `PUT /api/rule`: read or save enabled/threshold/window settings.
- `PATCH /api/incidents/{id}`: save status and note for a current match.
- `POST /api/demo`: explicitly add the demonstration scenarios.

The small `engine.corpus()` fixture is used for demos and regression tests. It is not an independent evaluation dataset and its results must not be reported as production accuracy.

## Evaluation phase: measure the detector

Open **Evaluation** and select **Run evaluation**. The saved rule runs against `evaluation/corpus.json`, not against your live logs or the demo fixture. Expand scenarios to inspect their event sequences and analyst-authored label explanations. Filter to misses and false alarms. **Download report** exports that exact run, including rule settings, corpus version/hash, timestamp, metrics, and scenario evidence. If settings change in this workspace, the last report is marked stale until rerun. Changes in another browser are picked up on Refresh.

With the default five-failure / 15-minute rule:

| Ground truth | Alert raised | No alert |
| --- | --- | --- |
| 6 malicious scenarios | 3 true positives (TP) | 3 false negatives (FN) |
| 6 benign scenarios | 1 false positive (FP) | 5 true negatives (TN) |

- **Recall = TP / (TP + FN) = 50%.** How many labelled attacks were detected?
- **Precision = TP / (TP + FP) = 75%.** How many alerted scenarios were actually malicious?
- **False-positive rate = FP / (FP + TN) = 16.7%.** How many benign scenarios caused an alert? This is different from the fraction of alerts that are false.

Each scenario is evaluated in isolation and counts once, regardless of incident count. A metric with zero denominator is JSON `null` and appears as **N/A**, not zero. Evaluation never changes the live database or triage notes.

### Why the default rule makes errors

The three missed attacks are low-and-slow activity outside the time window, a client-address change, and compromise after only three guesses. The false alarm is an approved authentication test with a genuinely suspicious sequence. Its approval context is in the scenario label, not in the detector's event inputs.

Try setting the threshold to 8, then rerun. False-positive rate drops to 0%, but recall drops to 16.7%. Fewer alerts can mean more missed attacks. Restore 5 after the exercise if you want the default behavior. Disabling the rule gives zero recall and undefined precision because it raises no alerts.

### Reproduce without the website

```powershell
.\.venv\Scripts\python.exe evaluation.py --output evaluation-report.json
.\.venv\Scripts\python.exe evaluation.py --threshold 8 --window 15 --output strict-report.json
```

The CLI defaults to the documented default rule, not your SQLite settings. Pass `--threshold`, `--window`, or `--disabled` to reproduce a dashboard configuration. `--corpus` accepts another file using the same labelled scenario format. The API is `GET /api/evaluation` and uses the saved SQLite rule.

The fixed fixture can be rebuilt with `python scripts/create_evaluation_corpus.py`. Its labels come from authored scenarios and are never generated from rule predictions. This benchmark is separate from demos but was authored after the initial detector: **it is not a blind holdout**. Repeated tuning makes it a development benchmark. Before claiming generalization, freeze the rule and have another author create a larger unseen corpus, then report class balance, provenance, and results without retuning on that test set.

## Simulation phase: generate activity rather than upload prepared logs

Open **Run simulation**, choose a scenario, and select **Run scenario**. You will see the actual service request trace, HTTP responses, delivered events, saved rule snapshot, and resulting incidents. Use **Explore run events** to search its unique user, or **Review run incident** to open the current matching incident and mark it confirmed or benign.

| Scenario | Generated activity | Events | Incidents with default rule |
| --- | --- | --- | --- |
| Routine activity | 2 wrong passwords, successful login, ordinary API read | 4 | 0 |
| Suspicious takeover | 6 wrong passwords, successful login, privileged API action | 8 | 1 |
| Unsuccessful guessing | 7 wrong passwords, no successful login | 7 | 0 |

Zero takeover incidents in the last scenario does not mean the guessing is harmless; it means this particular rule requires a successful login and privileged action. All failed attempts remain searchable.

### What actually runs

The authentication service and business API are two mounted FastAPI applications in the same local engine process. This avoids requiring three server terminals. The scenario runner sends real HTTP request/response messages through HTTPX's in-process ASGI transport; internal service calls do not use network sockets. The optional CLI contacts the engine through localhost HTTP.

```text
Scenario runner
  POST /simulators/auth/login (wrong password -> 401, correct password -> 200)
    Authentication service emits an auth log using time/username/ip/event_type
      POST /api/events -> normalize -> SQLite
  POST /simulators/api/access (short-lived session required)
    Business API emits ordinary or privileged activity using timestamp/user/client/kind
      POST /api/events -> normalize -> SQLite
  Detection scans this run's stored events with the saved rule snapshot
    Incident queue -> event timeline -> analyst review
```

The apps generate timestamps at request time and execute at full speed. There is no artificial 15-minute wait, no future-dated log sequence, and no external attack traffic. A fresh `sim.<unique suffix>` account isolates each run from previous activity. Unlike loading the fixed demo fixture, repeating a simulation intentionally creates new logs. Logs and review decisions remain in SQLite; the detailed latest-run panel lives only in the current browser tab.

The API requires a valid simulator session for the same client before emitting privileged activity. Passwords and session tokens are excluded from logs and run traces. Runner sessions are closed after the scenario; otherwise they expire after ten minutes or on server restart. Toy credentials and operations are solely for demonstration, not application authentication or real administrator changes.

### Run from the terminal

With the engine running at `http://127.0.0.1:8000`, open another terminal:

```powershell
.\.venv\Scripts\python.exe -m simulators.runner routine
.\.venv\Scripts\python.exe -m simulators.runner attack
.\.venv\Scripts\python.exe -m simulators.runner failed_attack
```

The CLI prints a JSON run report and returns a nonzero exit code on failure. It uses a fixed localhost destination and ignores HTTP proxy environment variables. It uses your saved rule, so altered thresholds or disabled detection can change the incident count.

API routes: `GET /api/simulations` lists scenarios; `POST /api/simulations/run` accepts `{"scenario":"attack"}` (or `routine` / `failed_attack`). Simulator routes are `/simulators/auth/login`, `/simulators/auth/logout`, and `/simulators/api/access`.

### Failure behavior and exercise

Every service waits for ingestion to acknowledge its event. If ingestion fails, the run stops and shows its failed step. Earlier delivered events are preserved: a multi-request simulation is not an atomic database transaction. Retrying starts a new run and does not roll back the old one. Keep the original report if diagnosing partial delivery.

Try routine activity first. Predict its event count, then inspect both log sources in Event explorer. Next run suspicious takeover and review the incident. Finally, raise the rule threshold to 8 and rerun the same scenario: the events still arrive, but six failures no longer meet the rule. Restore the threshold to 5 afterward if desired.
