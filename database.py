from contextlib import contextmanager
from datetime import datetime
import os
import sqlite3
from typing import Any, Iterator

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_SQLITE_PATH = os.path.join(BASE_DIR, "cybershield.db")

try:
    import psycopg  # type: ignore
except ImportError:
    psycopg = None

try:
    import psycopg2  # type: ignore
except ImportError:
    psycopg2 = None


def get_database_url() -> str:
    """Return normalized PostgreSQL DATABASE_URL if configured, else empty string."""
    url = (os.environ.get("DATABASE_URL") or "").strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    return url


def is_postgres() -> bool:
    """Return True when DATABASE_URL is configured for PostgreSQL."""
    return bool(get_database_url())


def get_sqlite_path() -> str:
    """Return the local SQLite database file path."""
    return os.environ.get("SQLITE_DB_PATH") or DEFAULT_SQLITE_PATH


@contextmanager
def get_connection() -> Iterator[Any]:
    """Yield a database connection for PostgreSQL (if DATABASE_URL is set) or SQLite."""
    db_url = get_database_url()
    if db_url:
        if psycopg is not None:
            conn = psycopg.connect(db_url)
        elif psycopg2 is not None:
            conn = psycopg2.connect(db_url)
        else:
            raise RuntimeError(
                "DATABASE_URL is set, but neither psycopg nor psycopg2 is installed."
            )
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()
    else:
        conn = sqlite3.connect(get_sqlite_path())
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def _adapt_sql(query: str) -> str:
    """Convert SQLite '?' placeholders to PostgreSQL '%s' when using PostgreSQL."""
    if is_postgres():
        return query.replace("?", "%s")
    return query


def _now_timestamp() -> str:
    """Return current local date and time formatted as YYYY-MM-DD HH:MM:SS."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db() -> None:
    """Create CyberShield database tables automatically if they do not exist."""
    pk_type = "SERIAL PRIMARY KEY" if is_postgres() else "INTEGER PRIMARY KEY AUTOINCREMENT"
    statements = [
        f"""
        CREATE TABLE IF NOT EXISTS phishing_scans (
            id {pk_type},
            score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS scam_checks (
            id {pk_type},
            score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS password_audits (
            id {pk_type},
            score INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
        f"""
        CREATE TABLE IF NOT EXISTS quiz_attempts (
            id {pk_type},
            score INTEGER NOT NULL,
            total INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )
        """,
    ]

    with get_connection() as conn:
        cur = conn.cursor()
        for stmt in statements:
            cur.execute(stmt)
        cur.close()


def save_phishing_scan(score: int, risk_level: str) -> None:
    """Persist only the phishing scan score, risk level, and timestamp (never full URLs)."""
    sql = _adapt_sql(
        "INSERT INTO phishing_scans (score, risk_level, created_at) VALUES (?, ?, ?)"
    )
    with get_connection() as conn:
        cur = conn.cursor()
        cur.execute(sql, (int(score), str(risk_level), _now_timestamp()))
        cur.close()


def save_scam_check(score: int, risk_level: str) -> None:
    """Persist only the scam check score, risk level, and timestamp (never full messages)."""
    sql = _adapt_sql(
        "INSERT INTO scam_checks (score, risk_level, created_at) VALUES (?, ?, ?)"
    )
    with get_connection() as conn:
        cur = conn.cursor()
        cur.execute(sql, (int(score), str(risk_level), _now_timestamp()))
        cur.close()


def save_password_audit(score: int) -> None:
    """Persist only the password strength score and timestamp (never passwords)."""
    sql = _adapt_sql(
        "INSERT INTO password_audits (score, created_at) VALUES (?, ?)"
    )
    with get_connection() as conn:
        cur = conn.cursor()
        cur.execute(sql, (int(score), _now_timestamp()))
        cur.close()


def save_quiz_attempt(score: int, total: int) -> None:
    """Persist quiz score, total questions, and timestamp."""
    sql = _adapt_sql(
        "INSERT INTO quiz_attempts (score, total, created_at) VALUES (?, ?, ?)"
    )
    with get_connection() as conn:
        cur = conn.cursor()
        cur.execute(sql, (int(score), int(total), _now_timestamp()))
        cur.close()


def _risk_color(risk_level: str) -> str:
    """Map risk level label to its UI badge color."""
    if risk_level == "High Risk":
        return "#ff5268"
    if risk_level == "Medium Risk":
        return "#ffb547"
    return "#39d99a"


def get_dashboard_stats() -> dict[str, Any]:
    """Read homepage counters and recent anonymized scan entries from the database."""
    with get_connection() as conn:
        cur = conn.cursor()

        cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN score >= 40 THEN 1 ELSE 0 END), 0) "
            "FROM phishing_scans"
        )
        phish_row = cur.fetchone()
        urls_scanned = int(phish_row[0] or 0)
        high_risk_urls = int(phish_row[1] or 0)

        cur.execute(
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN score >= 50 THEN 1 ELSE 0 END), 0) "
            "FROM scam_checks"
        )
        scam_row = cur.fetchone()
        messages_analyzed = int(scam_row[0] or 0)
        scam_messages_flagged = int(scam_row[1] or 0)

        cur.execute("SELECT COUNT(*) FROM password_audits")
        passwords_checked = int(cur.fetchone()[0] or 0)

        cur.execute("SELECT COUNT(*), AVG(score) FROM quiz_attempts")
        quiz_row = cur.fetchone()
        quizzes_completed = int(quiz_row[0] or 0)
        avg_raw = quiz_row[1]
        avg_quiz = round(float(avg_raw), 1) if avg_raw is not None else None

        cur.execute(
            "SELECT score, risk_level, created_at FROM phishing_scans "
            "ORDER BY id DESC LIMIT 5"
        )
        recent_rows = cur.fetchall()
        cur.close()

    recent_scans = [
        {
            "label": "URL Check",
            "score": int(row[0]),
            "level": str(row[1]),
            "color": _risk_color(str(row[1])),
            "time": str(row[2]),
        }
        for row in recent_rows
    ]

    return {
        "urls_scanned": urls_scanned,
        "high_risk_urls": high_risk_urls,
        "messages_analyzed": messages_analyzed,
        "scam_messages_flagged": scam_messages_flagged,
        "passwords_checked": passwords_checked,
        "quizzes_completed": quizzes_completed,
        "avg_quiz": avg_quiz,
        "recent_scans": recent_scans,
    }
