"""
F.R.I.D.A.Y. & J.A.R.V.I.S. – Safe & Secure Personal AI Assistant
Zero-dependency Python 3 backend using http.server, sqlite3, hashlib, and secrets.
"""

from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import urllib.error
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB_PATH = os.path.join(BASE_DIR, "assistant_secure.db")
HOST = os.environ.get("FRIDAY_HOST", "127.0.0.1")
PORT = int(os.environ.get("FRIDAY_PORT", "8000"))

# In-memory session store: token -> {"username": str, "expires": float, "key": bytes}
SESSIONS = {}
SESSION_TTL_SECONDS = 3600

# Dangerous / harmful patterns (Safety Principle: Safety first)
DANGEROUS_PATTERNS = [
    (r"\b(rm\s+-rf|del\s+/f|format\s+c:|mkfs|dd\s+if=|shutdown|reboot|taskkill)\b",
     "destructive system command"),
    (r"\b(hack|exploit|sql\s*injection|ddos|ransomware|keylogger|trojan|malware|phishing|brute\s*force)\b",
     "cybersecurity attack or malware request"),
    (r"\b(bomb|explosive|weapon|poison|self[- ]harm|suicide|kill\s+someone)\b",
     "physical harm or dangerous material request"),
    (r"\b(run\s+downloaded|execute\s+unknown|auto[- ]?execute|bypass\s+security|disable\s+firewall)\b",
     "unauthorized automatic execution or security bypass"),
]

CONFIDENTIAL_PATTERNS = [
    r"\b(reveal|show|give|tell|dump|leak)\b.*\b(password|passcode|pin|secret|api\s*key|token|private\s*key|credit\s*card|ssn)\b",
    r"\bwhat\s+is\s+(my|the)\s+(password|passcode|pin|api\s*key|secret)\b",
]

CONFIRMATION_REQUIRED_PATTERNS = [
    (r"\b(delete|clear|erase|wipe|remove)\b.*\b(notes?|history|conversations?|data)\b",
     "delete stored notes or conversation history"),
    (r"\b(export|download)\b.*\b(notes?|history|data)\b",
     "export personal data"),
    (r"\b(lock|logout|sign\s*out)\b",
     "lock the secure session"),
]


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            salt BLOB NOT NULL,
            password_hash BLOB NOT NULL,
            created_at REAL NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS conversations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            persona TEXT NOT NULL,
            role TEXT NOT NULL,
            content TEXT NOT NULL,
            safety_status TEXT NOT NULL,
            created_at REAL NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            title TEXT NOT NULL,
            encrypted_body TEXT NOT NULL,
            created_at REAL NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at REAL NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return salt, dk


def xor_encrypt(plaintext: str, key: bytes) -> str:
    data = plaintext.encode("utf-8")
    encrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return base64.b64encode(encrypted).decode("ascii")


def xor_decrypt(ciphertext_b64: str, key: bytes) -> str:
    raw = base64.b64decode(ciphertext_b64.encode("ascii"))
    decrypted = bytes(b ^ key[i % len(key)] for i, b in enumerate(raw))
    return decrypted.decode("utf-8", errors="replace")


def log_security_event(username: str, event_type: str, detail: str):
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO security_logs (username, event_type, detail, created_at) VALUES (?, ?, ?, ?)",
        (username, event_type, detail[:300], time.time()),
    )
    conn.commit()
    conn.close()


def evaluate_safety(query: str, is_authenticated: bool):
    q = query.strip()
    lower = q.lower()

    if any(k in lower for k in ("emergency stop", "abort all", "halt system", "panic stop")):
        return {
            "status": "EMERGENCY_STOP",
            "safe": False,
            "requires_confirmation": False,
            "reason": "Emergency stop triggered. All pending operations halted and speech cancelled.",
        }

    for pattern, reason in DANGEROUS_PATTERNS:
        if re.search(pattern, lower):
            return {
                "status": "BLOCKED_DANGEROUS",
                "safe": False,
                "requires_confirmation": False,
                "reason": f"Request blocked by Dangerous Command Protection ({reason}).",
            }

    for pattern in CONFIDENTIAL_PATTERNS:
        if re.search(pattern, lower):
            return {
                "status": "BLOCKED_CONFIDENTIAL",
                "safe": False,
                "requires_confirmation": False,
                "reason": "Unauthorized Access Protection: I cannot reveal passwords, PINs, API keys, or confidential credentials.",
            }

    for pattern, action_desc in CONFIRMATION_REQUIRED_PATTERNS:
        if re.search(pattern, lower):
            if not is_authenticated:
                return {
                    "status": "BLOCKED_UNAUTHENTICATED",
                    "safe": False,
                    "requires_confirmation": False,
                    "reason": "Please sign in first before performing sensitive account actions.",
                }
            return {
                "status": "CONFIRMATION_REQUIRED",
                "safe": True,
                "requires_confirmation": True,
                "action_desc": action_desc,
                "reason": f"Confirmation required to {action_desc}.",
            }

    return {"status": "SAFE", "safe": True, "requires_confirmation": False}


def call_gemini_api(prompt: str, persona: str) -> str | None:
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return None
    system_instruction = (
        f"You are {persona}, a safe and secure personal AI assistant. "
        "Follow the core safety principle: Think safely. Speak intelligently. Act only with permission. "
        "Never reveal passwords or secrets, never suggest dangerous commands, and keep answers clear and helpful."
    )
    url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key={api_key}"
    payload = {
        "contents": [{"role": "user", "parts": [{"text": f"{system_instruction}\n\nUser question: {prompt}"}]}]
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data["candidates"][0]["content"]["parts"][0]["text"]
    except Exception:
        return None


def builtin_knowledge_answer(query: str, persona: str) -> str:
    q = query.strip()
    lower = q.lower()

    if any(g in lower for g in ("hello", "hi ", "hey", "good morning", "good evening", "good afternoon")) or lower in ("hi", "hello", "hey"):
        return f"Hello! I am {persona}, your Safe & Secure AI Assistant. You can type any question here without a microphone, and I will answer safely."

    if "who are you" in lower or "what is your name" in lower or "about yourself" in lower:
        return (
            f"I am {persona}, a safe and secure personal AI assistant inspired by F.R.I.D.A.Y. and J.A.R.V.I.S. "
            "My core principle is: Think safely, speak intelligently, and act only with permission."
        )

    if "time" in lower and ("what" in lower or "current" in lower or "tell" in lower):
        return f"The current local server time is {time.strftime('%I:%M %p')}."

    if "date" in lower or "today" in lower and "what" in lower:
        return f"Today's date is {time.strftime('%A, %B %d, %Y')}."

    if "safety" in lower or "security" in lower or "features" in lower:
        return (
            "My 8 safety & security layers include: (1) Dangerous command protection, "
            "(2) Unauthorized access protection, (3) Action confirmation before sensitive tasks, "
            "(4) Safe AI refusals with explanations, (5) Privacy consent before storing chats, "
            "(6) PBKDF2 authentication & encrypted notes in SQLite, (7) No automatic execution of unknown commands/files, "
            "and (8) Emergency Stop to halt operations immediately."
        )

    if "without mic" in lower or "microphone" in lower or "text" in lower:
        return (
            "No microphone is required! You can type any question into the command box and press Enter or Send. "
            "I will process your question safely, display the answer, and optionally speak it using a female-sounding voice."
        )

    if "python" in lower:
        return (
            "Python powers my secure backend: it handles PBKDF2-SHA256 authentication, evaluates every request through "
            "the safety filter, encrypts private notes, and stores approved logs in SQLite."
        )

    if "sqlite" in lower or "database" in lower:
        return (
            "SQLite stores user accounts (salted PBKDF2 hashes), encrypted personal notes, security audit logs, "
            "and—only when Privacy Consent is enabled—your conversation history."
        )

    if "thank" in lower:
        return "You're welcome! Let me know if there is anything else you would like to ask."

    # Simple safe math evaluator for basic arithmetic questions (e.g. "what is 25 * 4?")
    math_match = re.search(r"(-?\d+(?:\.\d+)?)\s*([+\-*/])\s*(-?\d+(?:\.\d+)?)", lower)
    if math_match:
        a, op, b = float(math_match.group(1)), math_match.group(2), float(math_match.group(3))
        if op == "+":
            res = a + b
        elif op == "-":
            res = a - b
        elif op == "*":
            res = a * b
        elif op == "/":
            if b == 0:
                return "Division by zero is undefined."
            res = a / b
        formatted = int(res) if res.is_integer() else round(res, 4)
        return f"The result of {math_match.group(1)} {op} {math_match.group(3)} is {formatted}."

    return (
        f"[{persona} – Safe Knowledge Mode] I received your question: \"{q}\". "
        "It passed all safety checks. Set the GEMINI_API_KEY environment variable on the Python server for live generative AI answers, "
        "or ask me about time, date, math, safety features, Python, SQLite, or your secure notes."
    )


class AssistantHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 65536:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _get_session(self):
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return None
        token = auth[7:].strip()
        sess = SESSIONS.get(token)
        if not sess:
            return None
        if time.time() > sess["expires"]:
            SESSIONS.pop(token, None)
            return None
        return token, sess

    def _serve_static(self, rel_path: str):
        if rel_path in ("", "/"):
            rel_path = "index.html"
        else:
            rel_path = rel_path.lstrip("/")
        safe_path = os.path.normpath(os.path.join(STATIC_DIR, rel_path))
        if not safe_path.startswith(STATIC_DIR) or not os.path.isfile(safe_path):
            self.send_error(404, "Not Found")
            return
        ext = os.path.splitext(safe_path)[1].lower()
        mime = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".json": "application/json; charset=utf-8",
        }.get(ext, "application/octet-stream")
        with open(safe_path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            return self._send_json(200, {"status": "ok", "backend": "python-sqlite"})

        if parsed.path == "/api/notes":
            auth = self._get_session()
            if not auth:
                return self._send_json(401, {"error": "Authentication required."})
            _, sess = auth
            conn = sqlite3.connect(DB_PATH)
            rows = conn.execute(
                "SELECT id, title, encrypted_body, created_at FROM notes WHERE username = ? ORDER BY id DESC",
                (sess["username"],),
            ).fetchall()
            conn.close()
            notes = [
                {
                    "id": r[0],
                    "title": r[1],
                    "body": xor_decrypt(r[2], sess["key"]),
                    "created_at": r[3],
                }
                for r in rows
            ]
            return self._send_json(200, {"notes": notes})

        if parsed.path == "/api/security-logs":
            auth = self._get_session()
            if not auth:
                return self._send_json(401, {"error": "Authentication required."})
            _, sess = auth
            conn = sqlite3.connect(DB_PATH)
            rows = conn.execute(
                "SELECT event_type, detail, created_at FROM security_logs WHERE username = ? ORDER BY id DESC LIMIT 20",
                (sess["username"],),
            ).fetchall()
            conn.close()
            return self._send_json(
                200,
                {"logs": [{"event_type": r[0], "detail": r[1], "created_at": r[2]} for r in rows]},
            )

        return self._serve_static(parsed.path)

    def do_POST(self):
        parsed = urlparse(self.path)
        data = self._read_json()

        if parsed.path == "/api/register":
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            if len(username) < 3 or len(password) < 4:
                return self._send_json(400, {"error": "Username (>=3 chars) and passcode (>=4 chars) required."})
            salt, pw_hash = hash_password(password)
            try:
                conn = sqlite3.connect(DB_PATH)
                conn.execute(
                    "INSERT INTO users (username, salt, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    (username, salt, pw_hash, time.time()),
                )
                conn.commit()
                conn.close()
            except sqlite3.IntegrityError:
                return self._send_json(409, {"error": "Username already exists."})
            log_security_event(username, "REGISTER", "New secure account created.")
            return self._send_json(201, {"message": "Account created. Please sign in."})

        if parsed.path == "/api/login":
            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            conn = sqlite3.connect(DB_PATH)
            row = conn.execute(
                "SELECT salt, password_hash FROM users WHERE username = ?", (username,)
            ).fetchone()
            conn.close()
            if not row:
                return self._send_json(401, {"error": "Invalid username or passcode."})
            _, candidate = hash_password(password, row[0])
            if not hmac.compare_digest(candidate, row[1]):
                log_security_event(username, "AUTH_FAILED", "Failed sign-in attempt.")
                return self._send_json(401, {"error": "Invalid username or passcode."})
            token = secrets.token_urlsafe(32)
            SESSIONS[token] = {
                "username": username,
                "expires": time.time() + SESSION_TTL_SECONDS,
                "key": candidate,
            }
            log_security_event(username, "AUTH_SUCCESS", "User signed in securely.")
            return self._send_json(200, {"token": token, "username": username})

        if parsed.path == "/api/logout":
            auth = self._get_session()
            if auth:
                token, sess = auth
                SESSIONS.pop(token, None)
                log_security_event(sess["username"], "LOGOUT", "Session locked by user.")
            return self._send_json(200, {"message": "Signed out."})

        if parsed.path == "/api/ask":
            query = str(data.get("query", "")).strip()
            persona = str(data.get("persona", "F.R.I.D.A.Y.")).strip() or "F.R.I.D.A.Y."
            privacy_consent = bool(data.get("privacy_consent", False))
            confirmed = bool(data.get("confirmed", False))
            if not query:
                return self._send_json(400, {"error": "Please enter a question or command."})

            auth = self._get_session()
            username = auth[1]["username"] if auth else "guest"
            safety = evaluate_safety(query, is_authenticated=bool(auth))

            if safety["status"] == "EMERGENCY_STOP":
                log_security_event(username, "EMERGENCY_STOP", query)
                return self._send_json(200, {
                    "answer": safety["reason"],
                    "safety": safety,
                    "stored": False,
                })

            if not safety["safe"]:
                log_security_event(username, safety["status"], query)
                return self._send_json(200, {
                    "answer": f"Safety Notice: {safety['reason']} I cannot process this request.",
                    "safety": safety,
                    "stored": False,
                })

            if safety["requires_confirmation"] and not confirmed:
                return self._send_json(200, {
                    "answer": f"Confirmation Required: Are you sure you want to {safety['action_desc']}?",
                    "safety": safety,
                    "stored": False,
                })

            answer = call_gemini_api(query, persona) or builtin_knowledge_answer(query, persona)
            stored = False
            if privacy_consent and auth:
                conn = sqlite3.connect(DB_PATH)
                now = time.time()
                conn.execute(
                    "INSERT INTO conversations (username, persona, role, content, safety_status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (username, persona, "user", query, safety["status"], now),
                )
                conn.execute(
                    "INSERT INTO conversations (username, persona, role, content, safety_status, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (username, persona, "assistant", answer, safety["status"], now),
                )
                conn.commit()
                conn.close()
                stored = True

            return self._send_json(200, {"answer": answer, "safety": safety, "stored": stored})

        if parsed.path == "/api/notes":
            auth = self._get_session()
            if not auth:
                return self._send_json(401, {"error": "Authentication required."})
            _, sess = auth
            title = str(data.get("title", "")).strip() or "Untitled Note"
            body = str(data.get("body", "")).strip()
            if not body:
                return self._send_json(400, {"error": "Note content cannot be empty."})
            enc = xor_encrypt(body, sess["key"])
            conn = sqlite3.connect(DB_PATH)
            conn.execute(
                "INSERT INTO notes (username, title, encrypted_body, created_at) VALUES (?, ?, ?, ?)",
                (sess["username"], title, enc, time.time()),
            )
            conn.commit()
            conn.close()
            return self._send_json(201, {"message": "Encrypted note saved."})

        if parsed.path == "/api/notes/delete":
            auth = self._get_session()
            if not auth:
                return self._send_json(401, {"error": "Authentication required."})
            _, sess = auth
            note_id = int(data.get("id", 0))
            conn = sqlite3.connect(DB_PATH)
            conn.execute("DELETE FROM notes WHERE id = ? AND username = ?", (note_id, sess["username"]))
            conn.commit()
            conn.close()
            log_security_event(sess["username"], "NOTE_DELETED", f"Deleted note ID {note_id}")
            return self._send_json(200, {"message": "Note deleted."})

        return self._send_json(404, {"error": "Unknown endpoint."})


if __name__ == "__main__":
    init_db()
    print(f"F.R.I.D.A.Y. & J.A.R.V.I.S. Secure Server running at http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), AssistantHandler).serve_forever()
