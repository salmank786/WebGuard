# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""Database, passwords, sessions and licence checks for WebGuard."""
import base64, contextlib, datetime, hashlib, hmac, json, os, secrets, sqlite3, time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get('WEBGUARD_AUTH_DB') or HERE.parent / 'data' / 'webguard_auth.sqlite3')
PUBLIC_KEY = HERE / 'public_key.pem'
SESSION_SECONDS = 8 * 3600
ITERATIONS = 600_000


@contextlib.contextmanager
def connect():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=10)
    try:
        with db:
            db.executescript('''
              CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, salt BLOB NOT NULL,
                  pw_hash BLOB NOT NULL, must_change INTEGER NOT NULL DEFAULT 1);
              CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, username TEXT NOT NULL,
                  expires REAL NOT NULL);
              CREATE TABLE IF NOT EXISTS license(id INTEGER PRIMARY KEY CHECK(id=1), key TEXT NOT NULL);
            ''')
            yield db
    finally:
        db.close()


def _hash(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, ITERATIONS)


def set_password(username, password, must_change=False):
    if len(password) < 10:
        raise ValueError('Password must be at least 10 characters.')
    salt = secrets.token_bytes(16)
    with connect() as db:
        db.execute('INSERT OR REPLACE INTO users VALUES(?,?,?,?)',
                   (username, salt, _hash(password, salt), int(must_change)))
        db.execute('DELETE FROM sessions WHERE username=?', (username,))


def check_password(username, password):
    with connect() as db:
        row = db.execute('SELECT salt, pw_hash FROM users WHERE username=?', (username,)).fetchone()
    salt, expected = row if row else (b'0' * 16, b'')   # same work for unknown users
    return hmac.compare_digest(_hash(password, salt), expected)


def new_session(username):
    token = secrets.token_urlsafe(32)
    with connect() as db:
        db.execute('DELETE FROM sessions WHERE expires<?', (time.time(),))
        db.execute('INSERT INTO sessions VALUES(?,?,?)',
                   (hashlib.sha256(token.encode()).hexdigest(), username, time.time() + SESSION_SECONDS))
    return token


def session_user(token):
    """Return (username, must_change) or None."""
    if not token:
        return None
    with connect() as db:
        return db.execute('''SELECT u.username, u.must_change FROM sessions s JOIN users u USING(username)
                             WHERE s.token_hash=? AND s.expires>?''',
                          (hashlib.sha256(token.encode()).hexdigest(), time.time())).fetchone()


def end_session(token):
    with connect() as db:
        db.execute('DELETE FROM sessions WHERE token_hash=?',
                   (hashlib.sha256((token or '').encode()).hexdigest(),))


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def verify_license(key):
    """Return the licence details, or raise ValueError with a readable reason."""
    try:
        body, signature = ''.join(key.split()).split('.')
        payload, signature = _unb64(body), _unb64(signature)
        public = serialization.load_pem_public_key(PUBLIC_KEY.read_bytes())
        public.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        info = json.loads(payload)
        expires = datetime.date.fromisoformat(info['expires'])
    except (ValueError, KeyError, InvalidSignature) as exc:
        raise ValueError('This license number is not valid.') from exc
    if expires < datetime.date.today():
        raise ValueError(f'This license expired on {expires}.')
    return info


def save_license(key):
    info = verify_license(key)
    with connect() as db:
        db.execute('INSERT OR REPLACE INTO license VALUES(1,?)', (''.join(key.split()),))
    return info


def license_info():
    with connect() as db:
        row = db.execute('SELECT key FROM license WHERE id=1').fetchone()
    if not row:
        return None
    try:
        return verify_license(row[0])
    except ValueError:
        return None
