# F.R.I.D.A.Y. & J.A.R.V.I.S. – Safe & Secure Personal AI Assistant

A futuristic, safety-first personal AI assistant built with **HTML, CSS, JavaScript, Python, SQLite, and optional AI API (Gemini)** that **works completely without a microphone** (full text-based Q&A mode, plus optional voice recognition and female-sounding voice output).

## Core Safety Principle
> **Think safely. Speak intelligently. Act only with permission.**

## Implemented Safety & Security Features
1. **Dangerous Command Protection**: Blocks destructive commands (`rm -rf`, `format`, `shutdown`, malware/exploit/harm requests) with a clear refusal explanation.
2. **Unauthorized Access Protection**: Refuses requests to reveal passwords, PINs, API keys, or confidential data.
3. **Action Confirmation**: Requires explicit user confirmation before sensitive actions (e.g., deleting notes or locking/signing out).
4. **Safe AI Responses**: Explains *why* harmful requests are blocked.
5. **Privacy Protection**: Conversations are **not** saved unless the user enables **Privacy Save: ON**.
6. **Secure Access & Encryption**: Uses PBKDF2-HMAC-SHA256 password hashing, bearer session tokens, and encrypted notes in SQLite (`assistant_secure.db`).
7. **No Automatic Execution**: Never auto-executes unknown commands or downloaded files.
8. **Emergency Protection**: Prominent **EMERGENCY STOP** button (or typing `emergency stop`) immediately halts operations and cancels speech output.

## How to Run

### Option 1: Full Python + SQLite Mode (Recommended)
1. Ensure Python 3 is installed.
2. (Optional) Set `GEMINI_API_KEY` for live generative AI answers:
   ```powershell
   $env:GEMINI_API_KEY="your-api-key-here"
   ```
3. Start the server:
   ```powershell
   python server.py
   ```
4. Open `http://127.0.0.1:8000` in your browser.

### Option 2: Instant No-Server / No-Mic Browser Mode
Open `static/index.html` directly in any modern browser. It automatically runs in **Offline Safe Mode** with full text Q&A, safety checks, and female-sounding voice output—no microphone or server required.
