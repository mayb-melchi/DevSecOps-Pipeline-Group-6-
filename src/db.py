"""
Data-access layer. Every query is parameterised — no string
concatenation or f-strings anywhere near SQL.
Uses sqlite3 for portability; swap the connection for Postgres later.
"""
import sqlite3
from pathlib import Path
from contextlib import contextmanager

DB_PATH = Path(__file__).resolve().parent.parent / "data" / "juiceshop.db"


def _ensure_dir():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)


def get_connection(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = str(db_path or DB_PATH)
    _ensure_dir()
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_tables(conn: sqlite3.Connection) -> None:
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT    NOT NULL UNIQUE,
            email    TEXT    NOT NULL UNIQUE,
            pw_hash  TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS products (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            name     TEXT    NOT NULL,
            category TEXT    NOT NULL DEFAULT 'general',
            price    REAL    NOT NULL CHECK(price >= 0)
        );

        CREATE TABLE IF NOT EXISTS reviews (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL REFERENCES products(id),
            user_id    INTEGER NOT NULL REFERENCES users(id),
            rating     INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
            comment    TEXT    NOT NULL
        );

        CREATE TABLE IF NOT EXISTS feedback (
            id      INTEGER PRIMARY KEY AUTOINCREMENT,
            name    TEXT NOT NULL,
            email   TEXT NOT NULL,
            subject TEXT NOT NULL,
            message TEXT NOT NULL
        );
    """)


# ---- user operations ----

def create_user(conn: sqlite3.Connection, username: str,
                email: str, pw_hash: str) -> int:
    cur = conn.execute(
        "INSERT INTO users (username, email, pw_hash) VALUES (?, ?, ?)",
        (username, email, pw_hash),
    )
    conn.commit()
    return cur.lastrowid


def get_user_by_name(conn: sqlite3.Connection, username: str) -> dict | None:
    row = conn.execute(
        "SELECT id, username, email FROM users WHERE username = ?",
        (username,),
    ).fetchone()
    return dict(row) if row else None


# ---- product operations ----

def search_products(conn: sqlite3.Connection, query: str,
                    category: str = "all", page: int = 1,
                    per_page: int = 20) -> list[dict]:
    offset = (page - 1) * per_page
    if category == "all":
        rows = conn.execute(
            "SELECT id, name, category, price FROM products "
            "WHERE name LIKE ? LIMIT ? OFFSET ?",
            (f"%{query}%", per_page, offset),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT id, name, category, price FROM products "
            "WHERE name LIKE ? AND category = ? LIMIT ? OFFSET ?",
            (f"%{query}%", category, per_page, offset),
        ).fetchall()
    return [dict(r) for r in rows]


def add_product(conn: sqlite3.Connection, name: str,
                category: str, price: float) -> int:
    cur = conn.execute(
        "INSERT INTO products (name, category, price) VALUES (?, ?, ?)",
        (name, category, price),
    )
    conn.commit()
    return cur.lastrowid


# ---- review operations ----

def add_review(conn: sqlite3.Connection, product_id: int,
               user_id: int, rating: int, comment: str) -> int:
    cur = conn.execute(
        "INSERT INTO reviews (product_id, user_id, rating, comment) "
        "VALUES (?, ?, ?, ?)",
        (product_id, user_id, rating, comment),
    )
    conn.commit()
    return cur.lastrowid


def get_reviews_for_product(conn: sqlite3.Connection,
                            product_id: int) -> list[dict]:
    rows = conn.execute(
        "SELECT r.id, r.rating, r.comment, u.username "
        "FROM reviews r JOIN users u ON r.user_id = u.id "
        "WHERE r.product_id = ? ORDER BY r.id DESC",
        (product_id,),
    ).fetchall()
    return [dict(r) for r in rows]


# ---- feedback ----

def add_feedback(conn: sqlite3.Connection, name: str, email: str,
                 subject: str, message: str) -> int:
    cur = conn.execute(
        "INSERT INTO feedback (name, email, subject, message) "
        "VALUES (?, ?, ?, ?)",
        (name, email, subject, message),
    )
    conn.commit()
    return cur.lastrowid
