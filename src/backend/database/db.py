"""SQLite repository handling audit history, violation indexing, analytics, and invariant logs."""

from __future__ import annotations

from contextlib import contextmanager
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from src.backend.models.schemas import AuditResult, InvariantSuiteResponse


class AuditDatabase:
    """Thread-safe SQLite store for audit results, violations, and invariant checks."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversation_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    channel TEXT NOT NULL,
                    audited_at TEXT NOT NULL,
                    turn_count INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    risk_classification TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    processing_time_ms REAL NOT NULL,
                    findings_count INTEGER NOT NULL,
                    sensitive_count INTEGER NOT NULL,
                    result_json TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_audit_runs_conv_id ON audit_runs(conversation_id);
                CREATE INDEX IF NOT EXISTS idx_audit_runs_risk ON audit_runs(risk_classification);
                CREATE INDEX IF NOT EXISTS idx_audit_runs_audited_at ON audit_runs(audited_at);

                CREATE TABLE IF NOT EXISTS violations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    audit_run_id INTEGER NOT NULL,
                    conversation_id TEXT NOT NULL,
                    finding_id TEXT NOT NULL,
                    policy_id TEXT NOT NULL,
                    policy_name TEXT NOT NULL,
                    category TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    turn_index INTEGER,
                    speaker TEXT,
                    redacted_evidence TEXT NOT NULL,
                    description TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    is_potential_risk INTEGER NOT NULL,
                    audited_at TEXT NOT NULL,
                    FOREIGN KEY (audit_run_id) REFERENCES audit_runs(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_violations_policy ON violations(policy_id);
                CREATE INDEX IF NOT EXISTS idx_violations_severity ON violations(severity);
                CREATE INDEX IF NOT EXISTS idx_violations_conv ON violations(conversation_id);

                CREATE TABLE IF NOT EXISTS invariant_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    executed_at TEXT NOT NULL,
                    total_invariants INTEGER NOT NULL,
                    passed_count INTEGER NOT NULL,
                    failed_count INTEGER NOT NULL,
                    results_json TEXT NOT NULL
                );
                """
            )

    def check_health(self) -> Tuple[bool, int]:
        """Verify SQLite connectivity and return total audit count."""
        try:
            with self._connection() as conn:
                conn.execute("SELECT 1;").fetchone()
                row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_runs;").fetchone()
                return True, int(row["cnt"]) if row else 0
        except sqlite3.Error:
            return False, 0

    def save_audit(self, result: AuditResult) -> int:
        """Persist a single AuditResult and its findings."""
        return self.save_batch_audits([result])[0]

    def save_batch_audits(self, results: Sequence[AuditResult]) -> List[int]:
        """Persist multiple AuditResult records in a single transaction."""
        if not results:
            return []
        inserted_ids: List[int] = []
        with self._connection() as conn:
            for res in results:
                cur = conn.execute(
                    """
                    INSERT INTO audit_runs (
                        conversation_id, agent_id, channel, audited_at, turn_count,
                        status, risk_classification, risk_score, processing_time_ms,
                        findings_count, sensitive_count, result_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        res.conversation_id,
                        res.agent_id,
                        res.channel,
                        res.audited_at,
                        res.turn_count,
                        res.status,
                        res.risk_classification.value,
                        res.risk_score,
                        res.processing_time_ms,
                        len(res.findings),
                        len(res.sensitive_data_detected),
                        res.model_dump_json(),
                    ),
                )
                run_id = int(cur.lastrowid)
                inserted_ids.append(run_id)

                if res.findings:
                    conn.executemany(
                        """
                        INSERT INTO violations (
                            audit_run_id, conversation_id, finding_id, policy_id, policy_name,
                            category, severity, confidence, turn_index, speaker,
                            redacted_evidence, description, remediation, is_potential_risk, audited_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        [
                            (
                                run_id,
                                res.conversation_id,
                                f.finding_id,
                                f.policy_id,
                                f.policy_name,
                                f.category.value,
                                f.severity.value,
                                f.confidence,
                                f.turn_index,
                                f.speaker,
                                f.redacted_evidence,
                                f.description,
                                f.remediation,
                                1 if f.is_potential_risk else 0,
                                res.audited_at,
                            )
                            for f in res.findings
                        ],
                    )
        return inserted_ids

    def get_history(
        self,
        limit: int = 50,
        offset: int = 0,
        risk_classification: Optional[str] = None,
        status: Optional[str] = None,
        policy_id: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Tuple[int, List[Dict[str, Any]]]:
        """Retrieve paginated audit history with optional filtering."""
        clauses: List[str] = []
        params: List[Any] = []

        if risk_classification:
            clauses.append("ar.risk_classification = ?")
            params.append(risk_classification)
        if status:
            clauses.append("ar.status = ?")
            params.append(status)
        if policy_id:
            clauses.append(
                "EXISTS (SELECT 1 FROM violations v WHERE v.audit_run_id = ar.id AND v.policy_id = ?)"
            )
            params.append(policy_id)
        if search:
            clauses.append("(ar.conversation_id LIKE ? OR ar.agent_id LIKE ?)")
            like = f"%{search.strip()}%"
            params.extend([like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

        with self._connection() as conn:
            count_row = conn.execute(
                f"SELECT COUNT(*) AS cnt FROM audit_runs ar {where_sql}", params
            ).fetchone()
            total = int(count_row["cnt"]) if count_row else 0

            rows = conn.execute(
                f"""
                SELECT ar.id, ar.result_json
                FROM audit_runs ar
                {where_sql}
                ORDER BY ar.id DESC
                LIMIT ? OFFSET ?
                """,
                [*params, limit, offset],
            ).fetchall()

        items = []
        for row in rows:
            parsed = json.loads(row["result_json"])
            parsed["audit_record_id"] = row["id"]
            items.append(parsed)
        return total, items

    def get_by_conversation_id(self, conversation_id: str) -> Optional[Dict[str, Any]]:
        """Fetch latest audit record for a given conversation_id."""
        with self._connection() as conn:
            row = conn.execute(
                """
                SELECT id, result_json
                FROM audit_runs
                WHERE conversation_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (conversation_id,),
            ).fetchone()
        if row is None:
            return None
        parsed = json.loads(row["result_json"])
        parsed["audit_record_id"] = row["id"]
        return parsed

    def get_all_for_export(
        self,
        risk_classification: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Retrieve matching audit records for CSV/JSON export."""
        _, items = self.get_history(
            limit=50000,
            offset=0,
            risk_classification=risk_classification,
            status=status,
        )
        return items

    def save_invariant_suite(self, suite: InvariantSuiteResponse) -> None:
        """Persist an invariant verification suite execution."""
        with self._connection() as conn:
            conn.execute(
                """
                INSERT INTO invariant_runs (
                    executed_at, total_invariants, passed_count, failed_count, results_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    suite.executed_at,
                    suite.total_invariants,
                    suite.passed_count,
                    suite.failed_count,
                    json.dumps(suite.invariants),
                ),
            )

    def get_analytics(self) -> Dict[str, Any]:
        """Compute live summary metrics, risk distribution, top policies, and trends."""
        with self._connection() as conn:
            summary_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_audited,
                    SUM(CASE WHEN status = 'Safe' THEN 1 ELSE 0 END) AS safe_count,
                    SUM(CASE WHEN status = 'Potential Risk' THEN 1 ELSE 0 END) AS potential_risk_count,
                    SUM(CASE WHEN status = 'Violation' THEN 1 ELSE 0 END) AS violation_count,
                    SUM(CASE WHEN risk_classification IN ('Critical', 'High') THEN 1 ELSE 0 END) AS critical_and_high_count,
                    COALESCE(AVG(risk_score), 0.0) AS average_risk_score,
                    COALESCE(AVG(processing_time_ms), 0.0) AS average_processing_ms
                FROM audit_runs
                """
            ).fetchone()

            risk_rows = conn.execute(
                """
                SELECT risk_classification, COUNT(*) AS cnt
                FROM audit_runs
                GROUP BY risk_classification
                """
            ).fetchall()

            cat_rows = conn.execute(
                """
                SELECT category, COUNT(*) AS cnt
                FROM violations
                GROUP BY category
                """
            ).fetchall()

            policy_rows = conn.execute(
                """
                SELECT policy_id, policy_name, severity, COUNT(*) AS cnt
                FROM violations
                GROUP BY policy_id, policy_name, severity
                ORDER BY cnt DESC
                LIMIT 10
                """
            ).fetchall()

            trend_rows = conn.execute(
                """
                SELECT
                    substr(audited_at, 1, 16) AS bucket,
                    COUNT(*) AS total,
                    SUM(CASE WHEN status = 'Violation' THEN 1 ELSE 0 END) AS violations,
                    SUM(CASE WHEN status = 'Safe' THEN 1 ELSE 0 END) AS safe
                FROM audit_runs
                GROUP BY bucket
                ORDER BY bucket DESC
                LIMIT 20
                """
            ).fetchall()

            inv_row = conn.execute(
                """
                SELECT total_invariants, passed_count
                FROM invariant_runs
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()

        risk_dist = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Safe": 0}
        for r in risk_rows:
            risk_dist[r["risk_classification"]] = int(r["cnt"])

        categories = {r["category"]: int(r["cnt"]) for r in cat_rows}
        top_policies = [
            {
                "policy_id": r["policy_id"],
                "policy_name": r["policy_name"],
                "severity": r["severity"],
                "count": int(r["cnt"]),
            }
            for r in policy_rows
        ]
        recent_trend = [
            {
                "bucket": r["bucket"],
                "total": int(r["total"]),
                "violations": int(r["violations"] or 0),
                "safe": int(r["safe"] or 0),
            }
            for r in reversed(trend_rows)
        ]

        invariant_pass_rate = 100.0
        if inv_row and inv_row["total_invariants"]:
            invariant_pass_rate = round(
                (int(inv_row["passed_count"]) / int(inv_row["total_invariants"])) * 100.0,
                2,
            )

        return {
            "total_audited": int(summary_row["total_audited"] or 0),
            "safe_count": int(summary_row["safe_count"] or 0),
            "potential_risk_count": int(summary_row["potential_risk_count"] or 0),
            "violation_count": int(summary_row["violation_count"] or 0),
            "critical_and_high_count": int(summary_row["critical_and_high_count"] or 0),
            "risk_distribution": risk_dist,
            "violation_categories": categories,
            "top_policies": top_policies,
            "recent_trend": recent_trend,
            "invariant_pass_rate": invariant_pass_rate,
            "average_risk_score": round(float(summary_row["average_risk_score"] or 0.0), 2),
            "average_processing_ms": round(float(summary_row["average_processing_ms"] or 0.0), 3),
        }
