import sqlite3
import os

from werkzeug.security import generate_password_hash
from config import Config


def get_db_connection():

    conn = sqlite3.connect(Config.DATABASE)

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    return conn


def init_db():

    os.makedirs(
        os.path.dirname(Config.DATABASE),
        exist_ok=True
    )

    conn = get_db_connection()

    cursor = conn.cursor()

    # USERS TABLE

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT UNIQUE NOT NULL,

            email TEXT UNIQUE NOT NULL,

            password TEXT NOT NULL,

            role TEXT NOT NULL DEFAULT 'user',

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    # SECURITY EVENTS TABLE

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            event_type TEXT NOT NULL,

            description TEXT,

            source_ip TEXT,

            severity TEXT DEFAULT 'Low',

            status TEXT DEFAULT 'Open',

            user_id INTEGER,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # FILES TABLE

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS files (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            user_id INTEGER NOT NULL,

            filename TEXT NOT NULL,

            file_hash TEXT,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # DIGITAL SIGNATURE TABLE

    cursor.execute("""
    CREATE TABLE IF NOT EXISTS digital_signatures (

        id INTEGER PRIMARY KEY AUTOINCREMENT,

        user_id INTEGER NOT NULL,

        file_id INTEGER,

        signature TEXT NOT NULL,

        public_key TEXT,

        algorithm TEXT DEFAULT 'RSA-PSS-SHA256',

        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

        FOREIGN KEY(user_id) REFERENCES users(id),

        FOREIGN KEY(file_id) REFERENCES files(id)
    )
""")



    # DATABASE MIGRATION

    columns = [
        row["name"]
        for row in cursor.execute(
            "PRAGMA table_info(digital_signatures)"
        ).fetchall()
    ]

    if "public_key" not in columns:

        cursor.execute("""
            ALTER TABLE digital_signatures
            ADD COLUMN public_key TEXT
        """)

    # VERIFICATION TABLE

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS verifications (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            user_id INTEGER NOT NULL,

            file_id INTEGER,

            result TEXT NOT NULL,

            verified_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(user_id) REFERENCES users(id),

            FOREIGN KEY(file_id) REFERENCES files(id)
        )
    """)

    # PASSWORD ANALYSIS TABLE

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS password_analysis (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            user_id INTEGER NOT NULL,

            strength TEXT NOT NULL,

            score INTEGER,

            analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # MITIGATION TABLE

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS mitigation (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            event_id INTEGER NOT NULL,

            action TEXT NOT NULL,

            remarks TEXT,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(event_id) REFERENCES security_events(id)
        )
    """)

    # RECOVERY TABLE

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS recovery (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            event_id INTEGER NOT NULL,

            action TEXT NOT NULL,

            status TEXT DEFAULT 'Pending',

            remarks TEXT,

            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY(event_id) REFERENCES security_events(id)
        )
    """)

    # CREATE DEFAULT ADMIN

    admin = cursor.execute(
        "SELECT id FROM users WHERE username = ?",
        ("admin",)
    ).fetchone()

    if admin is None:

        cursor.execute("""
            INSERT INTO users
            (username, email, password, role)
            VALUES (?, ?, ?, ?)
        """, (
            "admin",
            "admin@digitalshield.local",
            generate_password_hash("Admin@12345"),
            "admin"
        ))

    conn.commit()

    conn.close()


if __name__ == "__main__":

    init_db()

    print("Digital Shield Database Initialized Successfully!")