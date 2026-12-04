"""SQLite persistence. Every operation owns and closes its connection."""
from contextlib import closing
import sqlite3
import json
from pathlib import Path


class EventStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self.connect()) as connection, connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    user TEXT NOT NULL,
                    client TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    source TEXT NOT NULL,
                    action TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
                CREATE INDEX IF NOT EXISTS events_identity ON events(user, client, timestamp);
                CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS triage (
                    incident_id TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    note TEXT NOT NULL
                );
            """)

    def connect(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def ingest(self, events):
        with closing(self.connect()) as connection, connection:
            before = connection.total_changes
            connection.executemany(
                """INSERT INTO events (id, timestamp, user, client, kind, source, action)
                   VALUES (:id, :timestamp, :user, :client, :kind, :source, :action)
                   ON CONFLICT(id) DO NOTHING""", events)
            inserted = connection.total_changes - before
        return {"received": len(events), "inserted": inserted, "duplicates": len(events) - inserted}

    def search(self, *, user=None, client=None, kind=None, start=None, end=None, limit=100, offset=0):
        clauses, values = [], []
        for key, value in [("user", user), ("client", client), ("kind", kind)]:
            if value is not None:
                clauses.append(f"{key} = ?")
                values.append(value)
        for operator, value in [(">=", start), ("<=", end)]:
            if value is not None:
                clauses.append(f"timestamp {operator} ?")
                values.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with closing(self.connect()) as connection:
            total = connection.execute("SELECT COUNT(*) FROM events" + where, values).fetchone()[0]
            rows = connection.execute(
                "SELECT * FROM events" + where + " ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
                [*values, limit, offset]).fetchall()
        return {"total": total, "limit": limit, "offset": offset, "events": [dict(row) for row in rows]}

    def all_events(self):
        # shortcut: in-memory scans suit local learning datasets; use incremental SQL windows for production volume.
        with closing(self.connect()) as connection:
            return [dict(row) for row in connection.execute("SELECT * FROM events ORDER BY timestamp, id")]

    def get_rule(self):
        from engine import DEFAULT_RULE
        with closing(self.connect()) as connection:
            row = connection.execute("SELECT value FROM settings WHERE key = 'rule'").fetchone()
        return json.loads(row[0]) if row else dict(DEFAULT_RULE)

    def save_rule(self, rule):
        with closing(self.connect()) as connection, connection:
            connection.execute("INSERT INTO settings VALUES ('rule', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (json.dumps(rule),))

    def decisions(self):
        with closing(self.connect()) as connection:
            return {row['incident_id']: {"status": row['status'], "note": row['note']} for row in connection.execute("SELECT * FROM triage")}

    def save_decision(self, incident_id, status, note):
        with closing(self.connect()) as connection, connection:
            connection.execute("INSERT INTO triage VALUES (?, ?, ?) ON CONFLICT(incident_id) DO UPDATE SET status=excluded.status, note=excluded.note",
                               (incident_id, status, note))
