from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


class ASMDiffScanner:
    """블랙박스 공격 표면 변화 탐지(ASM Diff) 엔진.

    이전 스캔 스냅샷(SQLite)과 현재 스캔 결과를 비교하여
    새로 열린 경로, 사라진 경로, 새로 발생한 CWE 이슈를 즉시 탐지함.
    """

    def __init__(self, db_path: str | Path = "logs/asm_snapshots.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _init_db(self) -> None:
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS asm_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_host TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    urls_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL
                )
                """
            )

    def record_and_diff(
        self,
        target_url: str,
        discovered_urls: list[str],
        finding_signatures: list[str],
    ) -> dict[str, Any]:
        """현재 스캔을 저장하고 직전 스캔 대비 공격 표면 변화량(Diff)을 반환."""
        host = (urlparse(target_url).netloc or target_url).lower()
        curr_urls = sorted(set(discovered_urls))
        curr_findings = sorted(set(finding_signatures))

        with sqlite3.connect(self.db_path) as conn:
            prev = conn.execute(
                """
                SELECT timestamp, urls_json, findings_json
                FROM asm_runs
                WHERE target_host = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (host,),
            ).fetchone()

            conn.execute(
                """
                INSERT INTO asm_runs (target_host, timestamp, urls_json, findings_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    host,
                    datetime.now(timezone.utc).isoformat(),
                    json.dumps(curr_urls, ensure_ascii=False),
                    json.dumps(curr_findings, ensure_ascii=False),
                ),
            )

        if prev is None:
            return {
                "has_previous": False,
                "previous_timestamp": None,
                "new_urls": curr_urls,
                "removed_urls": [],
                "new_findings": curr_findings,
                "resolved_findings": [],
            }

        prev_ts, prev_urls_raw, prev_findings_raw = prev
        prev_urls = set(json.loads(prev_urls_raw))
        prev_findings = set(json.loads(prev_findings_raw))

        return {
            "has_previous": True,
            "previous_timestamp": prev_ts,
            "new_urls": sorted(set(curr_urls) - prev_urls),
            "removed_urls": sorted(prev_urls - set(curr_urls)),
            "new_findings": sorted(set(curr_findings) - prev_findings),
            "resolved_findings": sorted(prev_findings - set(curr_findings)),
        }
