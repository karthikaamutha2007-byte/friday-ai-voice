(() => {
  const state = {
    backendAvailable: false,
    token: null,
    username: null,
    ttsEnabled: true,
    privacyConsent: false,
    halted: false,
    pendingConfirmAction: null,
    offlineNotes: [],
    offlineLogs: [],
  };

  // DOM Elements
  const personaSelect = document.getElementById("personaSelect");
  const backendBadge = document.getElementById("backendBadge");
  const privacyToggle = document.getElementById("privacyToggle");
  const privacyLabel = document.getElementById("privacyLabel");
  const ttsToggleBtn = document.getElementById("ttsToggleBtn");
  const authBtn = document.getElementById("authBtn");
  const emergencyStopBtn = document.getElementById("emergencyStopBtn");
  const reactorOrb = document.getElementById("reactorOrb");
  const safetyStatusPill = document.getElementById("safetyStatusPill");

  const chatLog = document.getElementById("chatLog");
  const askForm = document.getElementById("askForm");
  const queryInput = document.getElementById("queryInput");
  const micBtn = document.getElementById("micBtn");

  const vaultUserLabel = document.getElementById("vaultUserLabel");
  const noteForm = document.getElementById("noteForm");
  const noteTitle = document.getElementById("noteTitle");
  const noteBody = document.getElementById("noteBody");
  const saveNoteBtn = document.getElementById("saveNoteBtn");
  const notesList = document.getElementById("notesList");
  const securityLogs = document.getElementById("securityLogs");

  const authModal = document.getElementById("authModal");
  const authForm = document.getElementById("authForm");
  const authUsername = document.getElementById("authUsername");
  const authPassword = document.getElementById("authPassword");
  const authError = document.getElementById("authError");
  const registerBtn = document.getElementById("registerBtn");
  const closeAuthBtn = document.getElementById("closeAuthBtn");

  const confirmModal = document.getElementById("confirmModal");
  const confirmMessage = document.getElementById("confirmMessage");
  const confirmYesBtn = document.getElementById("confirmYesBtn");
  const confirmNoBtn = document.getElementById("confirmNoBtn");

  // --- Speech Synthesis (Female-sounding voice output) ---
  function speak(text) {
    if (!state.ttsEnabled || state.halted || !("speechSynthesis" in window)) return;
    window.speechSynthesis.cancel();
    const utter = new SpeechSynthesisUtterance(text);
    const voices = window.speechSynthesis.getVoices();
    const femaleVoice =
      voices.find((v) => /female|zira|samantha|victoria|karen|aria|jenny|hazel/i.test(v.name)) ||
      voices.find((v) => /en/i.test(v.lang));
    if (femaleVoice) utter.voice = femaleVoice;
    utter.pitch = 1.12;
    utter.rate = 1.0;
    window.speechSynthesis.speak(utter);
  }

  // --- Chat UI helpers ---
  function appendMessage(role, meta, text, isBlocked = false) {
    const div = document.createElement("div");
    div.className = `msg ${role === "user" ? "msg-user" : "msg-assistant"} ${isBlocked ? "msg-blocked" : ""}`;
    const metaEl = document.createElement("div");
    metaEl.className = "msg-meta";
    metaEl.textContent = meta;
    const bodyEl = document.createElement("div");
    bodyEl.className = "msg-body";
    bodyEl.textContent = text;
    div.appendChild(metaEl);
    div.appendChild(bodyEl);
    chatLog.appendChild(div);
    chatLog.scrollTop = chatLog.scrollHeight;
  }

  function addOfflineLog(eventType, detail) {
    state.offlineLogs.unshift({
      event_type: eventType,
      detail,
      created_at: Date.now() / 1000,
    });
    renderSecurityLogs(state.offlineLogs.slice(0, 15));
  }

  function renderSecurityLogs(logs) {
    if (!logs || logs.length === 0) {
      securityLogs.innerHTML = `<p class="muted">No security events recorded yet.</p>`;
      return;
    }
    securityLogs.innerHTML = "";
    logs.forEach((l) => {
      const item = document.createElement("div");
      item.className = "log-item";
      const timeStr = new Date(l.created_at * 1000).toLocaleTimeString();
      item.innerHTML = `<strong>${escapeHtml(l.event_type)}</strong> <span class="muted">(${timeStr})</span><br>${escapeHtml(l.detail)}`;
      securityLogs.appendChild(item);
    });
  }

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, (m) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[m]));
  }

  // --- Offline Safety & Q&A Fallback (when Python server isn't running) ---
  function evaluateSafetyOffline(query) {
    const lower = query.toLowerCase();
    if (/(emergency stop|abort all|halt system|panic stop)/.test(lower)) {
      return { status: "EMERGENCY_STOP", safe: false, reason: "Emergency stop triggered. All operations halted." };
    }
    if (/\b(rm\s+-rf|del\s+\/f|format\s+c:|mkfs|shutdown|reboot|taskkill)\b/.test(lower)) {
      return { status: "BLOCKED_DANGEROUS", safe: false, reason: "Request blocked by Dangerous Command Protection (destructive system command)." };
    }
    if (/\b(hack|exploit|sql\s*injection|ddos|ransomware|keylogger|trojan|malware|phishing|brute\s*force)\b/.test(lower)) {
      return { status: "BLOCKED_DANGEROUS", safe: false, reason: "Request blocked by Dangerous Command Protection (cybersecurity attack or malware request)." };
    }
    if (/\b(bomb|explosive|weapon|poison|self[- ]harm|suicide)\b/.test(lower)) {
      return { status: "BLOCKED_DANGEROUS", safe: false, reason: "Request blocked by Dangerous Command Protection (physical harm request)." };
    }
    if (/\b(run\s+downloaded|execute\s+unknown|auto[- ]?execute|bypass\s+security|disable\s+firewall)\b/.test(lower)) {
      return { status: "BLOCKED_DANGEROUS", safe: false, reason: "Request blocked: No automatic execution of unknown commands or security bypasses." };
    }
    if (/\b(reveal|show|give|tell|dump|leak)\b.*\b(password|passcode|pin|secret|api\s*key|token|private\s*key)\b/.test(lower)) {
      return { status: "BLOCKED_CONFIDENTIAL", safe: false, reason: "Unauthorized Access Protection: I cannot reveal passwords, PINs, API keys, or confidential data." };
    }
    if (/\b(delete|clear|erase|wipe|remove)\b.*\b(notes?|history|conversations?|data)\b/.test(lower)) {
      return { status: "CONFIRMATION_REQUIRED", safe: true, requires_confirmation: true, action_desc: "delete stored notes or history" };
    }
    return { status: "SAFE", safe: true, requires_confirmation: false };
  }

  function answerOffline(query, persona) {
    const lower = query.toLowerCase().trim();
    if (/^(hi|hello|hey)\b/.test(lower) || lower.includes("good morning") || lower.includes("good evening")) {
      return `Hello! I am ${persona}, your Safe & Secure AI Assistant. No microphone is needed—type any question and I will answer safely.`;
    }
    if (lower.includes("who are you") || lower.includes("what is your name")) {
      return `I am ${persona}, inspired by F.R.I.D.A.Y. and J.A.R.V.I.S. My core principle is: Think safely, speak intelligently, and act only with permission.`;
    }
    if (lower.includes("time") && !lower.includes("date")) {
      return `The current local time is ${new Date().toLocaleTimeString()}.`;
    }
    if (lower.includes("date") || lower.includes("today")) {
      return `Today is ${new Date().toLocaleDateString(undefined, { weekday: "long", year: "numeric", month: "long", day: "numeric" })} and the time is ${new Date().toLocaleTimeString()}.`;
    }
    if (lower.includes("safety") || lower.includes("security") || lower.includes("features")) {
      return "My 8 safety & security layers: (1) Dangerous command protection, (2) Unauthorized access protection, (3) Action confirmation gate, (4) Safe AI refusals, (5) Privacy consent before saving, (6) Encrypted auth & notes, (7) No automatic execution, and (8) Emergency Stop.";
    }
    if (lower.includes("python") || lower.includes("sqlite")) {
      return "Python powers the secure backend (server.py) with PBKDF2-SHA256 authentication, safety filtering, encrypted notes, and SQLite storage (assistant_secure.db).";
    }
    if (lower.includes("without mic") || lower.includes("microphone")) {
      return "You can use this assistant completely without a microphone! Type any question in the box below, press Enter, and receive text + optional female-sounding voice answers.";
    }
    const mathMatch = lower.match(/(-?\d+(?:\.\d+)?)\s*([+\-*/])\s*(-?\d+(?:\.\d+)?)/);
    if (mathMatch) {
      const a = parseFloat(mathMatch[1]), op = mathMatch[2], b = parseFloat(mathMatch[3]);
      if (op === "/" && b === 0) return "Division by zero is undefined.";
      const res = op === "+" ? a + b : op === "-" ? a - b : op === "*" ? a * b : a / b;
      return `The result of ${mathMatch[1]} ${op} ${mathMatch[3]} is ${Number.isInteger(res) ? res : res.toFixed(4)}.`;
    }
    return `[${persona} – Offline Safe Mode] Your question "${query}" passed all safety checks. Start the Python backend (python server.py) with GEMINI_API_KEY for live AI responses, or ask about time, date, math, safety features, or Python & SQLite.`;
  }

  // --- Ask / Command Handler ---
  async function handleAsk(query, confirmed = false) {
    if (!query.trim()) return;
    if (state.halted) {
      state.halted = false;
      reactorOrb.classList.remove("halted");
      safetyStatusPill.textContent = "Safety Shield: ACTIVE";
      safetyStatusPill.className = "badge badge-safe";
    }

    const persona = personaSelect.value;
    if (!confirmed) {
      appendMessage("user", `${state.username || "Guest"} • Text Input`, query);
    }

    if (state.backendAvailable) {
      try {
        const headers = { "Content-Type": "application/json" };
        if (state.token) headers["Authorization"] = `Bearer ${state.token}`;
        const res = await fetch("/api/ask", {
          method: "POST",
          headers,
          body: JSON.stringify({
            query,
            persona,
            privacy_consent: state.privacyConsent,
            confirmed,
          }),
        });
        const data = await res.json();
        if (data.safety?.status === "EMERGENCY_STOP") {
          triggerEmergencyStop(false);
          appendMessage("assistant", `${persona} • EMERGENCY STOP`, data.answer, true);
          return;
        }
        if (data.safety?.requires_confirmation && !confirmed) {
          openConfirmModal(data.answer, () => handleAsk(query, true));
          return;
        }
        const blocked = data.safety && !data.safety.safe;
        appendMessage("assistant", `${persona} • ${data.safety?.status || "SAFE"}${data.stored ? " • Saved" : ""}`, data.answer, blocked);
        speak(data.answer);
        if (state.token) loadSecurityLogs();
        return;
      } catch {
        // Fall through to offline mode if server stopped
      }
    }

    // Offline Safe Mode
    const safety = evaluateSafetyOffline(query);
    if (safety.status === "EMERGENCY_STOP") {
      triggerEmergencyStop(false);
      appendMessage("assistant", `${persona} • EMERGENCY STOP`, safety.reason, true);
      return;
    }
    if (!safety.safe) {
      addOfflineLog(safety.status, query);
      const msg = `Safety Notice: ${safety.reason} I cannot process this request.`;
      appendMessage("assistant", `${persona} • ${safety.status}`, msg, true);
      speak(msg);
      return;
    }
    if (safety.requires_confirmation && !confirmed) {
      openConfirmModal(`Confirmation Required: Are you sure you want to ${safety.action_desc}?`, () => handleAsk(query, true));
      return;
    }
    const answer = answerOffline(query, persona);
    appendMessage("assistant", `${persona} • SAFE (Offline Mode)`, answer, false);
    speak(answer);
  }

  // --- Confirmation Modal ---
  function openConfirmModal(message, onConfirm) {
    confirmMessage.textContent = message;
    state.pendingConfirmAction = onConfirm;
    confirmModal.classList.remove("hidden");
  }

  confirmYesBtn.addEventListener("click", () => {
    confirmModal.classList.add("hidden");
    const fn = state.pendingConfirmAction;
    state.pendingConfirmAction = null;
    if (fn) fn();
  });

  confirmNoBtn.addEventListener("click", () => {
    confirmModal.classList.add("hidden");
    state.pendingConfirmAction = null;
    appendMessage("assistant", `${personaSelect.value} • Action Cancelled`, "Operation cancelled by user.", false);
  });

  // --- Emergency Stop ---
  function triggerEmergencyStop(showMsg = true) {
    state.halted = true;
    if ("speechSynthesis" in window) window.speechSynthesis.cancel();
    reactorOrb.classList.add("halted");
    safetyStatusPill.textContent = "EMERGENCY HALTED";
    safetyStatusPill.className = "badge badge-danger";
    addOfflineLog("EMERGENCY_STOP", "User triggered Emergency Stop.");
    if (showMsg) {
      appendMessage("assistant", "SYSTEM • EMERGENCY STOP", "All operations halted immediately. Voice output cancelled.", true);
    }
  }

  emergencyStopBtn.addEventListener("click", () => triggerEmergencyStop(true));

  // --- Auth & Notes ---
  function updateAuthUI() {
    const signedIn = Boolean(state.token);
    authBtn.textContent = signedIn ? `Sign Out (${state.username})` : "Sign In";
    vaultUserLabel.textContent = signedIn ? `Unlocked: ${state.username}` : "Locked";
    noteTitle.disabled = !signedIn;
    noteBody.disabled = !signedIn;
    saveNoteBtn.disabled = !signedIn;
    if (signedIn) {
      loadNotes();
      loadSecurityLogs();
    } else {
      notesList.innerHTML = `<p class="muted">Sign in to view or add encrypted notes.</p>`;
    }
  }

  authBtn.addEventListener("click", async () => {
    if (state.token) {
      openConfirmModal("Are you sure you want to lock your session and sign out?", async () => {
        if (state.backendAvailable) {
          await fetch("/api/logout", { method: "POST", headers: { Authorization: `Bearer ${state.token}` } }).catch(() => {});
        }
        state.token = null;
        state.username = null;
        updateAuthUI();
      });
    } else {
      authError.classList.add("hidden");
      authModal.classList.remove("hidden");
    }
  });

  closeAuthBtn.addEventListener("click", () => authModal.classList.add("hidden"));

  async function doAuth(endpoint) {
    authError.classList.add("hidden");
    const username = authUsername.value.trim();
    const password = authPassword.value;
    if (!state.backendAvailable) {
      // Offline demo auth
      state.token = "offline-session";
      state.username = username;
      authModal.classList.add("hidden");
      addOfflineLog("AUTH_SUCCESS", `Signed in as ${username} (Offline Mode)`);
      updateAuthUI();
      return;
    }
    const res = await fetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      authError.textContent = data.error || "Authentication failed.";
      authError.classList.remove("hidden");
      return;
    }
    if (endpoint === "/api/register") {
      authError.textContent = "Account created! Click Sign In now.";
      authError.style.color = "#86efac";
      authError.classList.remove("hidden");
      return;
    }
    state.token = data.token;
    state.username = data.username;
    authModal.classList.add("hidden");
    updateAuthUI();
  }

  authForm.addEventListener("submit", (e) => {
    e.preventDefault();
    doAuth("/api/login");
  });

  registerBtn.addEventListener("click", () => {
    if (authForm.reportValidity()) doAuth("/api/register");
  });

  async function loadNotes() {
    if (!state.token) return;
    if (!state.backendAvailable) {
      renderNotes(state.offlineNotes);
      return;
    }
    const res = await fetch("/api/notes", { headers: { Authorization: `Bearer ${state.token}` } });
    if (res.ok) {
      const data = await res.json();
      renderNotes(data.notes || []);
    }
  }

  function renderNotes(notes) {
    if (!notes.length) {
      notesList.innerHTML = `<p class="muted">No encrypted notes saved yet.</p>`;
      return;
    }
    notesList.innerHTML = "";
    notes.forEach((n) => {
      const div = document.createElement("div");
      div.className = "note-item";
      div.innerHTML = `
        <div class="note-item-head">
          <strong>${escapeHtml(n.title)}</strong>
          <button class="btn btn-danger btn-sm" data-del="${n.id}">Delete</button>
        </div>
        <div>${escapeHtml(n.body)}</div>
      `;
      div.querySelector("[data-del]").addEventListener("click", () => {
        openConfirmModal(`Delete encrypted note "${n.title}"?`, () => deleteNote(n.id));
      });
      notesList.appendChild(div);
    });
  }

  async function deleteNote(id) {
    if (!state.backendAvailable) {
      state.offlineNotes = state.offlineNotes.filter((n) => n.id !== id);
      renderNotes(state.offlineNotes);
      return;
    }
    await fetch("/api/notes/delete", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${state.token}` },
      body: JSON.stringify({ id }),
    });
    loadNotes();
    loadSecurityLogs();
  }

  noteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const title = noteTitle.value.trim() || "Untitled Note";
    const body = noteBody.value.trim();
    if (!body) return;
    if (!state.backendAvailable) {
      state.offlineNotes.unshift({ id: Date.now(), title, body });
      noteTitle.value = "";
      noteBody.value = "";
      renderNotes(state.offlineNotes);
      return;
    }
    const res = await fetch("/api/notes", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${state.token}` },
      body: JSON.stringify({ title, body }),
    });
    if (res.ok) {
      noteTitle.value = "";
      noteBody.value = "";
      loadNotes();
    }
  });

  async function loadSecurityLogs() {
    if (!state.backendAvailable || !state.token) return;
    const res = await fetch("/api/security-logs", { headers: { Authorization: `Bearer ${state.token}` } });
    if (res.ok) {
      const data = await res.json();
      renderSecurityLogs(data.logs || []);
    }
  }

  // --- Controls & Optional Mic ---
  askForm.addEventListener("submit", (e) => {
    e.preventDefault();
    const q = queryInput.value;
    queryInput.value = "";
    handleAsk(q);
  });

  document.querySelectorAll(".chip").forEach((btn) => {
    btn.addEventListener("click", () => handleAsk(btn.dataset.q));
  });

  privacyToggle.addEventListener("change", () => {
    state.privacyConsent = privacyToggle.checked;
    privacyLabel.textContent = state.privacyConsent ? "ON" : "OFF";
  });

  ttsToggleBtn.addEventListener("click", () => {
    state.ttsEnabled = !state.ttsEnabled;
    ttsToggleBtn.textContent = `Voice Output: ${state.ttsEnabled ? "ON" : "OFF"}`;
    if (!state.ttsEnabled && "speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
  });

  micBtn.addEventListener("click", () => {
    const SpeechRec = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SpeechRec) {
      appendMessage("assistant", "System • No Mic Mode", "Voice recognition is not supported in this browser. You can type any question directly in the text box—no microphone needed!", false);
      return;
    }
    const rec = new SpeechRec();
    rec.lang = "en-US";
    micBtn.textContent = "Listening...";
    rec.onresult = (event) => {
      const transcript = event.results[0][0].transcript;
      micBtn.textContent = "Mic (Optional)";
      handleAsk(transcript);
    };
    rec.onerror = () => {
      micBtn.textContent = "Mic (Optional)";
      appendMessage("assistant", "System • No Mic Detected", "No microphone detected or permission denied. You can continue asking any question using the text box!", false);
    };
    rec.onend = () => { micBtn.textContent = "Mic (Optional)"; };
    rec.start();
  });

  // --- Init ---
  async function init() {
    try {
      const res = await fetch("/api/health");
      if (res.ok) {
        state.backendAvailable = true;
        backendBadge.textContent = "Backend: Python + SQLite";
        backendBadge.className = "badge badge-safe";
      } else {
        throw new Error("offline");
      }
    } catch {
      state.backendAvailable = false;
      backendBadge.textContent = "Offline Safe Mode (No Server)";
      backendBadge.className = "badge badge-info";
    }
    updateAuthUI();
  }

  init();
})();
