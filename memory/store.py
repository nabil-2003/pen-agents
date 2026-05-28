from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from threading import Lock
from typing import List, Optional

from memory.models import Endpoint, Finding, ScanSession, Technology


class SharedMemory:
    """Thread-safe in-memory store with SQLite persistence for findings."""

    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = Lock()
        self.session: Optional[ScanSession] = None
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT,
                    status TEXT,
                    started_at TEXT,
                    finished_at TEXT,
                    data JSON
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT,
                    title TEXT,
                    severity TEXT,
                    owasp TEXT,
                    data JSON
                );
                """
            )

    def start_session(self, target: str) -> ScanSession:
        with self._lock:
            self.session = ScanSession(target=target)
            return self.session

    def get_session(self) -> ScanSession:
        if not self.session:
            raise RuntimeError("No active scan session")
        return self.session

    def add_endpoint(self, endpoint: Endpoint) -> None:
        with self._lock:
            s = self.get_session()
            if not any(e.url == endpoint.url and e.method == endpoint.method for e in s.endpoints):
                s.endpoints.append(endpoint)

    def add_technology(self, tech: Technology) -> None:
        with self._lock:
            s = self.get_session()
            if not any(t.name == tech.name for t in s.technologies):
                s.technologies.append(tech)

    def add_finding(self, finding: Finding) -> None:
        with self._lock:
            s = self.get_session()
            # dedupe by title + endpoint + parameter
            key = (finding.title, finding.endpoint, finding.parameter)
            for f in s.findings:
                if (f.title, f.endpoint, f.parameter) == key:
                    if finding.confidence > f.confidence:
                        s.findings.remove(f)
                        s.findings.append(finding)
                    return
            s.findings.append(finding)
            self._persist_finding(finding)

    def _persist_finding(self, finding: Finding) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO findings (id, scan_id, title, severity, owasp, data) VALUES (?,?,?,?,?,?)",
                (
                    finding.id,
                    self.session.id if self.session else "",
                    finding.title,
                    finding.severity.value,
                    finding.owasp.value,
                    finding.model_dump_json(),
                ),
            )

    def finish_session(self, status: str = "completed") -> ScanSession:
        from datetime import datetime

        with self._lock:
            s = self.get_session()
            s.status = status
            s.finished_at = datetime.utcnow()
            with sqlite3.connect(self.db_path) as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO scans (id, target, status, started_at, finished_at, data) VALUES (?,?,?,?,?,?)",
                    (
                        s.id,
                        s.target,
                        s.status,
                        s.started_at.isoformat(),
                        s.finished_at.isoformat() if s.finished_at else None,
                        s.model_dump_json(),
                    ),
                )
            return s

    def load_latest_scan(self) -> Optional[ScanSession]:
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT data FROM scans ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
        if row:
            return ScanSession.model_validate_json(row[0])
        return self.session

    def export_findings(self) -> List[Finding]:
        s = self.session or self.load_latest_scan()
        return s.findings if s else []


_memory: Optional[SharedMemory] = None


def get_memory(db_path: Optional[Path] = None) -> SharedMemory:
    global _memory
    if _memory is None:
        from config import get_settings

        path = db_path or (get_settings().output_path / "findings.db")
        _memory = SharedMemory(path)
    return _memory
