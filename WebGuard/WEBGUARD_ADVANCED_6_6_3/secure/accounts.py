# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Email accounts: register and owner approval."""
import contextlib, re
from . import store


@contextlib.contextmanager
def connect():
    with store.connect() as db:
        db.execute('CREATE TABLE IF NOT EXISTS profiles(username TEXT PRIMARY KEY, first TEXT, last TEXT, approved INTEGER NOT NULL DEFAULT 0)')
        yield db


def clean(email):
    return email.strip().lower()


def exists(email):
    with connect() as db:
        return db.execute('SELECT 1 FROM users WHERE username=?', (email,)).fetchone() is not None


def register(first, last, email, password, confirm):
    email, first, last = clean(email), first.strip()[:60], last.strip()[:60]
    if not first or not last:
        raise ValueError('Enter your first and last name.')
    if len(email) > 200 or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
        raise ValueError('Enter a valid email address.')
    if password != confirm:
        raise ValueError('The two passwords are not the same.')
    if len(password) < 10:
        raise ValueError('Password must be at least 10 characters.')
    if exists(email):
        return                                  # never overwrite an existing account
    with connect() as db:
        db.execute('INSERT OR REPLACE INTO profiles VALUES(?,?,?,0)', (email, first, last))
    store.set_password(email, password)


def approved(username):
    with connect() as db:
        row = db.execute('SELECT approved FROM profiles WHERE username=?', (username,)).fetchone()
    return row is None or bool(row[0])          # admin has no profile row


def approve(email):
    with connect() as db:
        return db.execute('UPDATE profiles SET approved=1 WHERE username=?', (clean(email),)).rowcount == 1


def waiting():
    with connect() as db:
        return db.execute('SELECT username, first, last FROM profiles WHERE approved=0').fetchall()
