const STORAGE_KEYS = {
  history: "obscuralens_history_v2",
  trusted: "obscuralens_trusted_v2",
  settings: "obscuralens_settings_v2"
};

const DEFAULT_SETTINGS = {
  autoSaveHistory: true,
  localTimeToggle: true
};

let currentResult = null;

const views = {
  dashboard: document.getElementById("dashboardView"),
  history: document.getElementById("historyView"),
  trusted: document.getElementById("trustedView"),
  settings: document.getElementById("settingsView")
};

const viewTitle = document.getElementById("viewTitle");
const navLinks = document.querySelectorAll(".nav-link");

const form = document.getElementById("analyzeForm");
const urlInput = document.getElementById("url");
const textInput = document.getElementById("text");
const htmlInput = document.getElementById("html");
const noteInput = document.getElementById("note");

const loadExampleBtn = document.getElementById("loadExample");
const loadExampleTopBtn = document.getElementById("loadExampleTop");
const clearFormBtn = document.getElementById("clearForm");

const emptyState = document.getElementById("emptyState");
const resultContent = document.getElementById("resultContent");
const ringProgress = document.getElementById("ringProgress");
const riskBadge = document.getElementById("riskBadge");
const scoreValue = document.getElementById("scoreValue");
const resultUrl = document.getElementById("resultUrl");
const resultHost = document.getElementById("resultHost");
const resultConfidence = document.getElementById("resultConfidence");
const resultDate = document.getElementById("resultDate");
const resultSummary = document.getElementById("resultSummary");
const resultAction = document.getElementById("resultAction");
const signalsList = document.getElementById("signalsList");
const saveTrustedBtn = document.getElementById("saveTrustedBtn");
const formError = document.getElementById("formError");
const analyzeBtn = form.querySelector('button[type="submit"]');

const historyList = document.getElementById("historyList");
const trustedList = document.getElementById("trustedList");
const clearHistoryBtn = document.getElementById("clearHistoryBtn");
const trustedForm = document.getElementById("trustedForm");
const trustedDomainInput = document.getElementById("trustedDomainInput");
const trustedDomainNote = document.getElementById("trustedDomainNote");

const autoSaveHistoryInput = document.getElementById("autoSaveHistory");
const localTimeToggleInput = document.getElementById("localTimeToggle");

const heroLatestScore = document.getElementById("heroLatestScore");
const heroLatestLevel = document.getElementById("heroLatestLevel");
const heroHistoryCount = document.getElementById("heroHistoryCount");

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
}

function newId() {
  if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
  return `id-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

function showError(message) {
  formError.textContent = message || "";
  formError.classList.toggle("hidden", !message);
}

function readStorage(key, fallback) {
  try {
    const value = localStorage.getItem(key);
    return value ? JSON.parse(value) : fallback;
  } catch {
    return fallback;
  }
}

function writeStorage(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    showError("Could not save to browser storage (it may be full or disabled).");
  }
}

function getSettings() {
  return { ...DEFAULT_SETTINGS, ...readStorage(STORAGE_KEYS.settings, {}) };
}

function saveSettings(settings) {
  writeStorage(STORAGE_KEYS.settings, settings);
}

function getHistory() {
  return readStorage(STORAGE_KEYS.history, []);
}

function saveHistory(history) {
  writeStorage(STORAGE_KEYS.history, history);
}

function getTrustedDomains() {
  return readStorage(STORAGE_KEYS.trusted, []);
}

function saveTrustedDomains(domains) {
  writeStorage(STORAGE_KEYS.trusted, domains);
}

function getRiskClass(level) {
  const normalized = (level || "").toLowerCase();
  if (normalized === "low") return "low";
  if (normalized === "guarded") return "guarded";
  if (normalized === "medium") return "medium";
  if (normalized === "high") return "high";
  return "critical";
}

function formatDate(dateString) {
  if (!dateString) return "-";
  const settings = getSettings();
  const date = new Date(dateString);
  if (Number.isNaN(date.getTime())) return String(dateString);
  return settings.localTimeToggle ? date.toLocaleString() : dateString;
}

function setRingScore(score) {
  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const bounded = Math.max(0, Math.min(100, Number(score) || 0));
  const offset = circumference - (bounded / 100) * circumference;
  ringProgress.style.strokeDasharray = `${circumference}`;
  ringProgress.style.strokeDashoffset = `${offset}`;
}

function updateHeroStats() {
  const history = getHistory();
  heroHistoryCount.textContent = history.length;

  if (history.length > 0) {
    heroLatestScore.textContent = history[0].riskScore;
    heroLatestLevel.textContent = history[0].riskLevel;
  } else {
    heroLatestScore.textContent = "--";
    heroLatestLevel.textContent = "No scan yet";
  }
}

function saveResultToHistory(result) {
  const settings = getSettings();
  if (!settings.autoSaveHistory) return;

  const history = getHistory();
  const updated = [result, ...history].slice(0, 50);
  saveHistory(updated);
  renderHistory();
  updateHeroStats();
}

function renderResult(result) {
  currentResult = result;
  emptyState.classList.add("hidden");
  resultContent.classList.remove("hidden");

  riskBadge.textContent = result.trusted ? `${result.riskLevel} · Trusted` : result.riskLevel;
  riskBadge.className = `risk-badge ${getRiskClass(result.riskLevel)}`;
  scoreValue.textContent = result.riskScore;
  resultUrl.textContent = result.url || "-";
  resultHost.textContent = result.hostname || "-";
  resultConfidence.textContent = result.confidence || "-";
  resultDate.textContent = formatDate(result.analyzedAt);
  resultSummary.textContent = result.summary || "-";
  resultAction.textContent = result.recommendedAction || "-";

  setRingScore(result.riskScore);

  signalsList.innerHTML = "";

  if (!result.signals || !result.signals.length) {
    const li = document.createElement("li");
    li.innerHTML = `<div class="signal-title">No suspicious signals detected</div>`;
    signalsList.appendChild(li);
    return;
  }

  result.signals.forEach((signal) => {
    const li = document.createElement("li");
    li.innerHTML = `
      <div class="signal-title">${escapeHtml(signal.label)}</div>
      <div>${escapeHtml(signal.reason)}</div>
      <div class="signal-meta">
        Category: ${escapeHtml(signal.category)} · Severity: ${escapeHtml(signal.severity)} · Weight: +${Number(signal.weight) || 0}
      </div>
    `;
    signalsList.appendChild(li);
  });
}

function renderHistory() {
  const history = getHistory();
  historyList.innerHTML = "";

  if (!history.length) {
    historyList.innerHTML = `
      <div class="stack-item">
        <div class="stack-title">No saved history</div>
        <div class="stack-sub">Run analyses to store local scan history.</div>
      </div>
    `;
    return;
  }

  history.forEach((item) => {
    const wrapper = document.createElement("div");
    wrapper.className = "stack-item";
    wrapper.innerHTML = `
      <div class="stack-item-head">
        <div>
          <div class="stack-title">${escapeHtml(item.title || item.hostname || "Manual Scan")}</div>
          <div class="stack-sub">${escapeHtml(item.url || "-")}</div>
          <div class="stack-sub">Score: ${Number(item.riskScore) || 0} · Level: ${escapeHtml(item.riskLevel)} · ${escapeHtml(formatDate(item.analyzedAt))}</div>
        </div>
        <div class="stack-actions">
          <button class="small-btn" data-action="view" data-id="${escapeHtml(item.id)}">View</button>
          <button class="small-btn" data-action="delete" data-id="${escapeHtml(item.id)}">Delete</button>
        </div>
      </div>
    `;
    historyList.appendChild(wrapper);
  });
}

function renderTrustedDomains() {
  const trusted = getTrustedDomains();
  trustedList.innerHTML = "";

  if (!trusted.length) {
    trustedList.innerHTML = `
      <div class="stack-item">
        <div class="stack-title">No trusted domains saved</div>
        <div class="stack-sub">Save trusted hosts to maintain an internal allowlist.</div>
      </div>
    `;
    return;
  }

  trusted.forEach((item) => {
    const wrapper = document.createElement("div");
    wrapper.className = "stack-item";
    wrapper.innerHTML = `
      <div class="stack-item-head">
        <div>
          <div class="stack-title">${escapeHtml(item.domain)}</div>
          <div class="stack-sub">${escapeHtml(item.note || "No note")}</div>
          <div class="stack-sub">Added: ${escapeHtml(formatDate(item.createdAt))}</div>
        </div>
        <div class="stack-actions">
          <button class="small-btn" data-action="remove-trusted" data-id="${escapeHtml(item.id)}">Remove</button>
        </div>
      </div>
    `;
    trustedList.appendChild(wrapper);
  });
}

function renderSettings() {
  const settings = getSettings();
  autoSaveHistoryInput.checked = settings.autoSaveHistory;
  localTimeToggleInput.checked = settings.localTimeToggle;
}

function switchView(viewKey) {
  Object.keys(views).forEach((key) => {
    views[key].classList.toggle("active", key === viewKey);
  });

  navLinks.forEach((link) => {
    link.classList.toggle("active", link.dataset.view === viewKey);
  });

  const titles = {
    dashboard: "Dashboard",
    history: "History",
    trusted: "Trusted Domains",
    settings: "Settings"
  };

  viewTitle.textContent = titles[viewKey] || "Dashboard";
}

function fillExample() {
  urlInput.value = "http://paypa1-login.com/verify?account=locked";
  textInput.value =
    "Urgent: Your PayPal account is suspended. Verify now and enter your password and OTP to avoid permanent lock. Refund pending. Scan to pay if needed.";
  htmlInput.value =
    '<form><input type="text" name="email"><input type="password" name="password"><input type="text" name="otp" placeholder="verification code"></form>';
  noteInput.value = "Phishing example";
}

function clearFormAndResult() {
  urlInput.value = "";
  textInput.value = "";
  htmlInput.value = "";
  noteInput.value = "";
  currentResult = null;
  showError("");
  resultContent.classList.add("hidden");
  emptyState.classList.remove("hidden");
  setRingScore(0);
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (analyzeBtn.disabled) return;

  const payload = {
    url: urlInput.value,
    text: textInput.value,
    html: htmlInput.value,
    note: noteInput.value,
    trusted: getTrustedDomains().map((item) => item.domain)
  };

  if (!payload.url.trim() && !payload.text.trim() && !payload.html.trim()) {
    showError("Enter a URL, website text, or HTML to analyze.");
    return;
  }

  showError("");
  analyzeBtn.disabled = true;
  analyzeBtn.textContent = "Analyzing...";

  try {
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(result.error || `Server error (${response.status})`);

    renderResult(result);
    saveResultToHistory(result);
    switchView("dashboard");
  } catch (err) {
    showError(err.message || "Could not reach the analysis server.");
  } finally {
    analyzeBtn.disabled = false;
    analyzeBtn.textContent = "Analyze";
  }
});

loadExampleBtn.addEventListener("click", fillExample);
loadExampleTopBtn.addEventListener("click", fillExample);
clearFormBtn.addEventListener("click", clearFormAndResult);

navLinks.forEach((link) => {
  link.addEventListener("click", () => {
    switchView(link.dataset.view);
  });
});

clearHistoryBtn.addEventListener("click", () => {
  saveHistory([]);
  renderHistory();
  updateHeroStats();
});

historyList.addEventListener("click", (e) => {
  const target = e.target;
  if (!(target instanceof HTMLElement)) return;

  const action = target.dataset.action;
  const id = target.dataset.id;
  if (!action || !id) return;

  const history = getHistory();

  if (action === "view") {
    const item = history.find((entry) => entry.id === id);
    if (!item) return;
    renderResult(item);
    switchView("dashboard");
  }

  if (action === "delete") {
    const filtered = history.filter((entry) => entry.id !== id);
    saveHistory(filtered);
    renderHistory();
    updateHeroStats();
  }
});

trustedForm.addEventListener("submit", (e) => {
  e.preventDefault();

  const domain = trustedDomainInput.value.trim().toLowerCase();
  const note = trustedDomainNote.value.trim();

  if (!domain) return;

  const trusted = getTrustedDomains();
  const exists = trusted.some((item) => item.domain === domain);
  if (exists) return;

  trusted.unshift({
    id: newId(),
    domain,
    note,
    createdAt: new Date().toISOString()
  });

  saveTrustedDomains(trusted);
  renderTrustedDomains();

  trustedDomainInput.value = "";
  trustedDomainNote.value = "";
});

trustedList.addEventListener("click", (e) => {
  const target = e.target;
  if (!(target instanceof HTMLElement)) return;

  const action = target.dataset.action;
  const id = target.dataset.id;

  if (action !== "remove-trusted" || !id) return;

  const trusted = getTrustedDomains().filter((item) => item.id !== id);
  saveTrustedDomains(trusted);
  renderTrustedDomains();
});

saveTrustedBtn.addEventListener("click", () => {
  if (!currentResult || !currentResult.hostname) return;

  const trusted = getTrustedDomains();
  const exists = trusted.some((item) => item.domain === currentResult.hostname);
  if (exists) return;

  trusted.unshift({
    id: newId(),
    domain: currentResult.hostname,
    note: currentResult.note || "Saved from analysis result",
    createdAt: new Date().toISOString()
  });

  saveTrustedDomains(trusted);
  renderTrustedDomains();
});

autoSaveHistoryInput.addEventListener("change", () => {
  const settings = getSettings();
  settings.autoSaveHistory = autoSaveHistoryInput.checked;
  saveSettings(settings);
});

localTimeToggleInput.addEventListener("change", () => {
  const settings = getSettings();
  settings.localTimeToggle = localTimeToggleInput.checked;
  saveSettings(settings);
  renderHistory();
  renderTrustedDomains();
  renderSettings();

  if (currentResult) {
    resultDate.textContent = formatDate(currentResult.analyzedAt);
  }
});

renderHistory();
renderTrustedDomains();
renderSettings();
updateHeroStats();
setRingScore(0);
switchView("dashboard");
