# Security Event Detection & Correlation Engine

A local learning project built incrementally with Python, FastAPI, and SQLite.

**Current slice:** an analyst dashboard with ingestion, normalization, search, configurable correlation, grouped incident timelines, and saved review decisions. A separate evaluation dataset is a later slice.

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
