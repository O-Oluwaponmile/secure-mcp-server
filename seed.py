"""Create the demo tables and insert missing fixtures without resetting edits."""

import sqlite3
from contextlib import closing
from pathlib import Path

DATABASE = Path(__file__).with_name("demo.sqlite3")


def seed(path: Path = DATABASE) -> None:
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("PRAGMA foreign_keys = ON")
        db.execute("""
            CREATE TABLE IF NOT EXISTS customers (
                id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS orders (
                id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id),
                total_cents INTEGER NOT NULL CHECK (total_cents >= 0)
            )
        """)
        db.executemany(
            "INSERT OR IGNORE INTO customers (id, name, email) VALUES (?, ?, ?)",
            [(1, "Ada Example", "ada@example.com"),
             (2, "Ben Sample", "ben@example.com"),
             (3, "Cam Demo", "cam@example.com")],
        )
        db.executemany(
            "INSERT OR IGNORE INTO orders (id, customer_id, total_cents) VALUES (?, ?, ?)",
            [(101, 1, 1299), (102, 2, 4900), (103, 1, 850), (104, 3, 2200)],
        )


if __name__ == "__main__":
    seed()
