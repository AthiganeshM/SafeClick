/* ============================================================
 * Theme Toggle (Dark Mode / Light Mode — saved in localStorage)
 * ============================================================ */

const THEME_KEY = "safeclick_theme";

function applyTheme(theme) {
  const mode = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", mode);
  const btn = document.getElementById("theme-toggle-btn");
  if (btn) {
    btn.textContent = mode === "light" ? "🌙 Dark" : "☀ Light";
    btn.setAttribute(
      "aria-label",
      mode === "light" ? "Switch to dark mode" : "Switch to light mode"
    );
  }
}

try {
  applyTheme(localStorage.getItem(THEME_KEY) || "dark");
} catch {
  applyTheme("dark");
}

document.getElementById("theme-toggle-btn").addEventListener("click", () => {
  const current = document.documentElement.getAttribute("data-theme") || "dark";
  const next = current === "light" ? "dark" : "light";
  applyTheme(next);
  try {
    localStorage.setItem(THEME_KEY, next);
  } catch {
    // Ignore storage errors
  }
});

/* SafeClick interactive web companion (strictly XSS-safe: textContent/DOM nodes only). */

const API_BASE = "/api/v1";
const HISTORY_KEY = "safeclick_recent_local_scans";

const VERDICT_LABELS = {
  trusted_official: "Official Domain",
  benign: "Reviewed Benign",
  unknown: "Unknown Site",
  suspected: "Suspected Risk",
  verified: "Verified Threat",
  confirmed: "Confirmed Threat",
};

const QUIZ_QUESTIONS = [
  {
    prompt: "Which link actually belongs to Google?",
    options: [
      { label: "https://google.com.fake-site.net/login", correct: false },
      { label: "https://mail.google.com/mail/u/0/", correct: true },
      { label: "https://g00gle.com/account", correct: false },
    ],
    explanation:
      "Always check the real registered domain right before the first single '/'. In mail.google.com it is google.com. The others actually connect to fake-site.net and g00gle.com!",
  },
  {
    prompt: "Where does a browser actually connect when you open https://google.com@evil.example/login ?",
    options: [
      { label: "google.com (because it appears first)", correct: false },
      { label: "evil.example (everything before '@' is ignored as userinfo)", correct: true },
    ],
    explanation:
      "The '@' trick hides a fake username before the real host. SafeClick strips userinfo and highlights the real destination: evil.example.",
  },
  {
    prompt: "A website shows the HTTPS padlock icon. Does that prove it is the official company website?",
    options: [
      { label: "Yes — HTTPS always proves company ownership", correct: false },
      { label: "No — HTTPS only encrypts traffic; phishing sites use it too", correct: true },
    ],
    explanation:
      "HTTPS encrypts your connection, and DNS only maps names to IP addresses. Neither proves who owns the website — always verify the registered domain!",
  },
  {
    prompt: "Which site is using a classic visual lookalike trick against Microsoft?",
    options: [
      { label: "https://account.microsoft.com/", correct: false },
      { label: "https://rnicrosoft.com/verify", correct: true },
      { label: "https://my-local-bakery.example/menu", correct: false },
    ],
    explanation:
      "'rn' placed side-by-side looks like 'm' in many fonts! SafeClick's confusable folder catches 'rnicrosoft' -> 'microsoft' immediately.",
  },
];

let lastScannedUrl = "";
let sessionScanCount = 0;
let quizIndex = 0;
let quizScore = 0;
let quizAnswered = false;

function getOrCreateReporterId() {
  const key = "safeclick_anon_reporter_id";
  try {
    let existing = localStorage.getItem(key);
    if (!existing) {
      const rand = crypto.randomUUID ? crypto.randomUUID() : String(Date.now()) + Math.random();
      existing = `web-${rand}`;
      localStorage.setItem(key, existing);
    }
    return existing;
  } catch {
    return "web-anonymous";
  }
}

function isSafeHttpUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return parsed.protocol === "https:" || parsed.protocol === "http:";
  } catch {
    return false;
  }
}

function setMascotMood(mood, message) {
  const orb = document.getElementById("mascot-orb");
  const bubble = document.getElementById("mascot-bubble");
  orb.className = `mascot-orb mood-${mood}`;
  bubble.textContent = message;
}

function setAlert(el, kind, message) {
  el.className = `alert ${kind}`;
  el.textContent = message;
  el.classList.remove("hidden");
}

function clearAlert(el) {
  el.classList.add("hidden");
  el.textContent = "";
}

function scoreColor(score, verdict) {
  if (verdict === "trusted_official" || verdict === "benign") return "#22c55e";
  if (score >= 80 || verdict === "confirmed" || verdict === "verified") return "#ef4444";
  if (score >= 50) return "#f59e0b";
  if (score >= 25) return "#38bdf8";
  return "#64748b";
}

function animateScore(target) {
  const scoreEl = document.getElementById("risk-score");
  const start = 0;
  const duration = 380;
  const startedAt = performance.now();

  function frame(now) {
    const progress = Math.min(1, (now - startedAt) / duration);
    const eased = 1 - Math.pow(1 - progress, 3);
    scoreEl.textContent = String(Math.round(start + (target - start) * eased));
    if (progress < 1) {
      requestAnimationFrame(frame);
    }
  }
  requestAnimationFrame(frame);
}

/* Tab Switching */
function switchTab(tabName) {
  for (const btn of document.querySelectorAll(".tab-btn")) {
    const active = btn.getAttribute("data-tab") === tabName;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", String(active));
  }
  for (const panel of document.querySelectorAll(".tab-panel")) {
    panel.classList.toggle("hidden", panel.id !== `tab-${tabName}`);
  }
}

for (const btn of document.querySelectorAll(".tab-btn")) {
  btn.addEventListener("click", () => {
    const tab = btn.getAttribute("data-tab");
    if (tab) switchTab(tab);
    if (tab === "quiz") {
      setMascotMood("idle", "Ready for a quick cyber challenge? Spot the real link vs. the sneaky trick!");
    } else if (tab === "report") {
      setMascotMood("idle", "Thanks for protecting others! Every report starts as pending review.");
    } else if (tab === "brands") {
      setMascotMood("safe", "These are our verified official company records — click Scan to test any of them!");
    }
  });
}

/* Local-only recent scan history */
function loadHistory() {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    const arr = raw ? JSON.parse(raw) : [];
    return Array.isArray(arr) ? arr : [];
  } catch {
    return [];
  }
}

function saveHistoryItem(url, domain, verdict) {
  try {
    const list = loadHistory().filter((item) => item.url !== url);
    list.unshift({ url, domain, verdict });
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 6)));
    renderHistory();
  } catch {
    // Ignore storage errors
  }
}

function renderHistory() {
  const strip = document.getElementById("recent-strip");
  const holder = document.getElementById("recent-chips");
  const items = loadHistory();
  holder.replaceChildren();

  if (items.length === 0) {
    strip.classList.add("hidden");
    return;
  }

  for (const item of items) {
    const chip = document.createElement("button");
    chip.type = "button";
    const cls =
      item.verdict === "trusted_official" || item.verdict === "benign"
        ? "chip recent-safe"
        : item.verdict === "suspected" || item.verdict === "verified" || item.verdict === "confirmed"
          ? "chip recent-warn"
          : "chip";
    chip.className = cls;
    chip.textContent = item.domain;
    chip.title = item.url;
    chip.addEventListener("click", () => {
      document.getElementById("url-input").value = item.url;
      runScan(item.url);
    });
    holder.appendChild(chip);
  }
  strip.classList.remove("hidden");
}

document.getElementById("clear-history-btn").addEventListener("click", () => {
  try {
    localStorage.removeItem(HISTORY_KEY);
  } catch {
    // Ignore
  }
  renderHistory();
});

/* Visual URL Anatomy Builder */
function renderUrlAnatomy(rawInput, data) {
  const container = document.getElementById("url-anatomy");
  container.replaceChildren();

  function addPart(role, value, extraClass = "") {
    const pill = document.createElement("div");
    pill.className = `part-pill ${extraClass}`.trim();

    const r = document.createElement("span");
    r.className = "part-role";
    r.textContent = role;

    const v = document.createElement("span");
    v.className = "part-val";
    v.textContent = value;

    pill.append(r, v);
    container.appendChild(pill);
  }

  let parsedRaw = null;
  try {
    parsedRaw = new URL(rawInput);
  } catch {
    // Fallback to normalized URL
    try {
      parsedRaw = new URL(data.normalized_url);
    } catch {
      return;
    }
  }

  addPart("Scheme", `${data.scheme}://`);

  if (parsedRaw.username || parsedRaw.password) {
    const fakePrefix = parsedRaw.password
      ? `${parsedRaw.username}:${parsedRaw.password}@`
      : `${parsedRaw.username}@`;
    addPart("Ignored '@' Trick!", fakePrefix, "role-spoof");
  }

  const host = data.hostname;
  const reg = data.registered_domain;
  if (host.endsWith(reg) && host.length > reg.length) {
    const sub = host.slice(0, host.length - reg.length - 1);
    const isSpoofSub = data.indicators.some(
      (i) => i.code === "BRAND_DOMAIN_IN_SUBDOMAIN" || i.code === "BRAND_IN_SUBDOMAIN"
    );
    addPart(isSpoofSub ? "Decoy Subdomain" : "Subdomain", sub, isSpoofSub ? "role-spoof" : "");
  }

  const regClass =
    data.verdict_status === "trusted_official" || data.verdict_status === "benign"
      ? "role-reg-safe"
      : data.verdict_status === "confirmed" || data.verdict_status === "verified"
        ? "role-reg-danger"
        : data.risk_score >= 25
          ? "role-reg-warn"
          : "";
  addPart("Real Registered Domain", reg, regClass);

  const normalizedObj = new URL(data.normalized_url);
  if (normalizedObj.pathname && normalizedObj.pathname !== "/") {
    addPart("Path", normalizedObj.pathname);
  }
}

async function checkHealth() {
  const pill = document.getElementById("health-pill");
  try {
    const res = await fetch(`${API_BASE}/health`);
    if (!res.ok) throw new Error("Health failed");
    const data = await res.json();
    if (data.database_ok) {
      pill.textContent = `API Online • v${data.version}`;
      pill.className = "health-pill ok";
    } else {
      pill.textContent = "Database Degraded";
      pill.className = "health-pill bad";
    }
  } catch {
    pill.textContent = "API Offline";
    pill.className = "health-pill bad";
  }
}

async function loadTrustedDomains() {
  const tbody = document.getElementById("brands-tbody");
  const statBrands = document.getElementById("stat-brands");
  try {
    const res = await fetch(`${API_BASE}/trusted-domains`);
    if (!res.ok) throw new Error("Brands fetch failed");
    const data = await res.json();
    tbody.replaceChildren();
    statBrands.textContent = String(data.count ?? 0);

    for (const item of data.items || []) {
      const tr = document.createElement("tr");

      const tdCompany = document.createElement("td");
      tdCompany.textContent = item.company_name;

      const tdDomain = document.createElement("td");
      tdDomain.className = "mono";
      tdDomain.textContent = item.registered_domain;

      const tdReport = document.createElement("td");
      if (item.official_report_url && isSafeHttpUrl(item.official_report_url)) {
        const a = document.createElement("a");
        a.href = item.official_report_url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = "Official Link ↗";
        tdReport.appendChild(a);
      } else {
        const span = document.createElement("span");
        span.className = "muted";
        span.textContent = "None verified";
        tdReport.appendChild(span);
      }

      const tdTest = document.createElement("td");
      const testBtn = document.createElement("button");
      testBtn.type = "button";
      testBtn.className = "mini-btn";
      testBtn.textContent = "Scan";
      testBtn.addEventListener("click", () => {
        const url = `https://${item.registered_domain}/`;
        document.getElementById("url-input").value = url;
        switchTab("scanner");
        runScan(url);
      });
      tdTest.appendChild(testBtn);

      tr.append(tdCompany, tdDomain, tdReport, tdTest);
      tbody.appendChild(tr);
    }
  } catch {
    tbody.replaceChildren();
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "muted";
    td.textContent = "Could not load trusted domains.";
    tr.appendChild(td);
    tbody.appendChild(tr);
  }
}

function renderScanResult(rawInput, data) {
  const panel = document.getElementById("scan-result");
  const badge = document.getElementById("verdict-badge");
  const domainEl = document.getElementById("result-domain");
  const explanationEl = document.getElementById("result-explanation");
  const fillEl = document.getElementById("score-bar-fill");
  const actionEl = document.getElementById("recommended-action");
  const metaUrl = document.getElementById("meta-url");
  const metaBrand = document.getElementById("meta-brand");
  const metaConf = document.getElementById("meta-confidence");
  const metaReports = document.getElementById("meta-reports");
  const listEl = document.getElementById("indicators-list");
  const reportLink = document.getElementById("official-report-link");
  const honestyNote = document.getElementById("honesty-note");

  lastScannedUrl = data.normalized_url;
  badge.className = `verdict-badge ${data.verdict_status}`;
  badge.textContent = VERDICT_LABELS[data.verdict_status] || data.verdict_status;

  domainEl.textContent = data.registered_domain;
  explanationEl.textContent = data.explanation;

  animateScore(data.risk_score);
  fillEl.style.width = `${Math.min(100, Math.max(0, data.risk_score))}%`;
  fillEl.style.background = scoreColor(data.risk_score, data.verdict_status);

  actionEl.textContent = data.recommended_action;
  metaUrl.textContent = data.normalized_url;
  metaBrand.textContent = data.matched_brand
    ? `${data.matched_brand.company_name} (${data.matched_brand.official_domain})`
    : "None matched";
  metaConf.textContent = `${Math.round(data.confidence * 100)}%`;
  metaReports.textContent = String(data.pending_report_count ?? 0);

  renderUrlAnatomy(rawInput, data);

  listEl.replaceChildren();
  if (!data.indicators || data.indicators.length === 0) {
    const li = document.createElement("li");
    li.className = "indicator-item sev-info";
    li.textContent = "No suspicious indicators found for this URL.";
    listEl.appendChild(li);
  } else {
    for (const ind of data.indicators) {
      const li = document.createElement("li");
      li.className = `indicator-item sev-${ind.severity}`;

      const head = document.createElement("div");
      head.className = "indicator-head";
      const codeSpan = document.createElement("span");
      codeSpan.className = "indicator-code";
      codeSpan.textContent = ind.code;
      const ptsSpan = document.createElement("span");
      ptsSpan.textContent = `${ind.severity.toUpperCase()} • +${ind.points}`;
      head.append(codeSpan, ptsSpan);

      const msg = document.createElement("div");
      msg.textContent = ind.message;

      li.append(head, msg);
      listEl.appendChild(li);
    }
  }

  if (data.official_report_channel && isSafeHttpUrl(data.official_report_channel) && !data.is_official) {
    reportLink.href = data.official_report_channel;
    reportLink.classList.remove("hidden");
  } else {
    reportLink.classList.add("hidden");
  }

  honestyNote.textContent = data.note || "";
  panel.classList.remove("hidden");

  // Update friendly mascot mood & speech bubble
  if (data.verdict_status === "trusted_official" || data.verdict_status === "benign") {
    setMascotMood(
      "safe",
      `All good! '${data.registered_domain}' matches a verified safe record. You can browse happily.`
    );
  } else if (data.verdict_status === "confirmed" || data.verdict_status === "verified") {
    setMascotMood(
      "danger",
      `Whoa, stay back! '${data.registered_domain}' is a confirmed threat. Don’t enter passwords or download anything here.`
    );
  } else if (data.risk_score >= 25) {
    setMascotMood(
      "warn",
      `Heads up! Look closely at the URL Anatomy — '${data.registered_domain}' looks suspicious (${data.risk_score}/100).`
    );
  } else {
    setMascotMood(
      "unknown",
      `I don’t know '${data.registered_domain}' yet, and no bad signs showed up. Unfamiliar doesn’t always mean dangerous!`
    );
  }
}

async function runScan(urlToScan) {
  const errorEl = document.getElementById("scan-error");
  const panel = document.getElementById("scan-result");
  const btn = document.getElementById("scan-btn");

  clearAlert(errorEl);
  btn.disabled = true;
  btn.textContent = "Scanning…";
  setMascotMood("scanning", "Inspecting the registered domain and checking for sneaky lookalikes…");

  try {
    const res = await fetch(`${API_BASE}/scan/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: urlToScan, source: "manual_scan" }),
    });
    const payload = await res.json();
    if (!res.ok) {
      panel.classList.add("hidden");
      setAlert(errorEl, "error", payload.detail || "Could not scan URL.");
      setMascotMood("unknown", "Oops — make sure that starts with http:// or https:// and has no spaces!");
      return;
    }
    sessionScanCount += 1;
    document.getElementById("stat-scans").textContent = String(sessionScanCount);
    saveHistoryItem(urlToScan, payload.registered_domain, payload.verdict_status);
    renderScanResult(urlToScan, payload);
  } catch {
    panel.classList.add("hidden");
    setAlert(errorEl, "error", "Could not reach the SafeClick API. Check that uvicorn is running.");
    setMascotMood("warn", "I couldn’t reach the SafeClick backend right now — check if uvicorn is running!");
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan URL";
  }
}

document.getElementById("scan-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const value = document.getElementById("url-input").value.trim();
  if (value) runScan(value);
});

for (const chip of document.querySelectorAll(".presets .chip[data-url]")) {
  chip.addEventListener("click", () => {
    const targetUrl = chip.getAttribute("data-url") || "";
    document.getElementById("url-input").value = targetUrl;
    runScan(targetUrl);
  });
}

document.getElementById("copy-url-btn").addEventListener("click", async () => {
  const btn = document.getElementById("copy-url-btn");
  if (!lastScannedUrl) return;
  try {
    await navigator.clipboard.writeText(lastScannedUrl);
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = "Copy Clean URL"; }, 1400);
  } catch {
    btn.textContent = "Copy failed";
  }
});

document.getElementById("prefill-report-btn").addEventListener("click", () => {
  if (lastScannedUrl) {
    document.getElementById("report-url").value = lastScannedUrl;
    switchTab("report");
    document.getElementById("report-url").focus();
  }
});

document.getElementById("report-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const feedback = document.getElementById("report-feedback");
  const btn = document.getElementById("report-btn");
  const url = document.getElementById("report-url").value.trim();
  const category = document.getElementById("report-category").value;
  const evidenceNote = document.getElementById("report-note").value.trim();

  clearAlert(feedback);
  btn.disabled = true;
  btn.textContent = "Submitting…";

  try {
    const res = await fetch(`${API_BASE}/reports`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url,
        category,
        evidence_note: evidenceNote || null,
        client_reporter_id: getOrCreateReporterId(),
      }),
    });
    const payload = await res.json();
    if (!res.ok) {
      setAlert(feedback, "error", payload.detail || "Report rejected.");
      return;
    }
    setAlert(
      feedback,
      payload.duplicate ? "info" : "success",
      `${payload.message} (Report #${payload.report_id}, status: ${payload.report_status})`
    );
    setMascotMood("safe", payload.duplicate ? "Good eye — you already reported that one!" : "Report saved as pending review. Thanks for helping keep the web safer!");
  } catch {
    setAlert(feedback, "error", "Could not reach the SafeClick API.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Submit Community Report";
  }
});

/* Interactive Spot the Fake Quiz */
function renderQuizQuestion() {
  const q = QUIZ_QUESTIONS[quizIndex];
  const promptEl = document.getElementById("quiz-prompt");
  const optsEl = document.getElementById("quiz-options");
  const fb = document.getElementById("quiz-feedback");
  const nextBtn = document.getElementById("quiz-next-btn");
  const restartBtn = document.getElementById("quiz-restart-btn");
  const stepLabel = document.getElementById("quiz-step-label");
  const fill = document.getElementById("quiz-progress-fill");

  quizAnswered = false;
  clearAlert(fb);
  nextBtn.classList.add("hidden");
  restartBtn.classList.add("hidden");

  stepLabel.textContent = `Question ${quizIndex + 1} of ${QUIZ_QUESTIONS.length}`;
  fill.style.width = `${((quizIndex + 1) / QUIZ_QUESTIONS.length) * 100}%`;
  promptEl.textContent = q.prompt;

  optsEl.replaceChildren();
  for (const opt of q.options) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "quiz-option";
    b.textContent = opt.label;
    b.addEventListener("click", () => {
      if (quizAnswered) return;
      quizAnswered = true;
      for (const allBtn of optsEl.querySelectorAll(".quiz-option")) {
        allBtn.disabled = true;
      }
      if (opt.correct) {
        b.classList.add("correct");
        quizScore += 1;
        document.getElementById("stat-quiz").textContent = `${quizScore}/${QUIZ_QUESTIONS.length}`;
        setAlert(fb, "success", `Nice catch! ${q.explanation}`);
        setMascotMood("safe", "Awesome! You spotted the truth like a cybersecurity pro!");
      } else {
        b.classList.add("wrong");
        setAlert(fb, "error", `Good try! ${q.explanation}`);
        setMascotMood("warn", "Tricky one! Check the explanation so it never fools you.");
      }

      if (quizIndex < QUIZ_QUESTIONS.length - 1) {
        nextBtn.classList.remove("hidden");
      } else {
        restartBtn.classList.remove("hidden");
      }
    });
    optsEl.appendChild(b);
  }
}

document.getElementById("quiz-next-btn").addEventListener("click", () => {
  quizIndex += 1;
  renderQuizQuestion();
});

document.getElementById("quiz-restart-btn").addEventListener("click", () => {
  quizIndex = 0;
  quizScore = 0;
  document.getElementById("stat-quiz").textContent = `0/${QUIZ_QUESTIONS.length}`;
  renderQuizQuestion();
  setMascotMood("idle", "Round two! Let’s beat your high score!");
});

checkHealth();
loadTrustedDomains();
renderHistory();
renderQuizQuestion();

/* ============================================================
 * Module 6: Email Phishing Scanner (text + read-only .eml)
 * ============================================================ */

const EMAIL_SCENARIOS = {
  sponsorship: {
    from_header: "YouTube Creator Deals <partners@promo-collab-offer.example>",
    reply_to: "payouts@fast-wire-reply.example",
    subject: "Paid Partnership Sponsorship Offer — Download Media Kit",
    body:
      "Hi Creator! We are offering a brand collaboration with YouTube Partner monetization bonuses. " +
      "Please act now and download the campaign contract and review the link within 24 hours: " +
      "https://youtube-partner-bonus.example/login",
    attachments: "Sponsorship_Offer.pdf.exe, media_kit.zip",
  },
  google_alert: {
    from_header: "Google Security <notice@security-check-mail.example>",
    reply_to: "helpdesk@collector-inbox.example",
    subject: "Final Warning: Your account suspended — verify within 24 hours",
    body:
      "Unusual sign-in detected on your account. Urgent action required! " +
      "Click immediately to verify your identity: https://google.com.fake-site.net/login",
    attachments: "",
  },
  harmless: {
    from_header: "Alex Rivera <alex@local-bakery-team.example>",
    reply_to: "",
    subject: "Weekend coffee catch-up",
    body: "Hey! Free to grab coffee near the park on Saturday afternoon? Let me know what time works best.",
    attachments: "directions.txt",
  },
};

function renderEmailResult(data) {
  const panel = document.getElementById("email-result");
  const banner = document.getElementById("email-warning-banner");
  const badge = document.getElementById("email-verdict-badge");
  const senderTitle = document.getElementById("email-sender-title");
  const explanation = document.getElementById("email-explanation");
  const scoreEl = document.getElementById("email-risk-score");
  const barFill = document.getElementById("email-score-bar-fill");
  const actionEl = document.getElementById("email-action");
  const indList = document.getElementById("email-indicators-list");
  const linksSec = document.getElementById("email-links-section");
  const linksList = document.getElementById("email-links-list");
  const attSec = document.getElementById("email-attachments-section");
  const attList = document.getElementById("email-attachments-list");
  const reportLink = document.getElementById("email-official-report-link");
  const noteEl = document.getElementById("email-note");

  if (data.risk_score >= 70) {
    banner.className = "warning-banner";
    banner.textContent = "WARNING: High phishing risk detected! Do not click links, reply, or open attachments.";
    banner.classList.remove("hidden");
  } else if (data.risk_score >= 40) {
    banner.className = "warning-banner amber";
    banner.textContent = "CAUTION: Multiple phishing or impersonation signs detected. Verify the sender independently.";
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }

  badge.className = `verdict-badge ${data.verdict_status}`;
  badge.textContent = VERDICT_LABELS[data.verdict_status] || data.verdict_status;
  senderTitle.textContent = data.sender_address || data.sender_domain || "Submitted Email";
  explanation.textContent = data.explanation;

  scoreEl.textContent = String(data.risk_score);
  barFill.style.width = `${Math.min(100, Math.max(0, data.risk_score))}%`;
  barFill.style.background = scoreColor(data.risk_score, data.verdict_status);
  actionEl.textContent = data.recommended_action;

  indList.replaceChildren();
  if (!data.indicators || data.indicators.length === 0) {
    const li = document.createElement("li");
    li.className = "indicator-item sev-info";
    li.textContent = "No phishing warning indicators detected in the submitted text.";
    indList.appendChild(li);
  } else {
    for (const ind of data.indicators) {
      const li = document.createElement("li");
      li.className = `indicator-item sev-${ind.severity}`;
      const head = document.createElement("div");
      head.className = "indicator-head";
      const code = document.createElement("span");
      code.className = "indicator-code";
      code.textContent = ind.code;
      const pts = document.createElement("span");
      pts.textContent = `${ind.severity.toUpperCase()} • +${ind.points}`;
      head.append(code, pts);
      const msg = document.createElement("div");
      msg.textContent = ind.message;
      li.append(head, msg);
      indList.appendChild(li);
    }
  }

  linksList.replaceChildren();
  if (data.links && data.links.length > 0) {
    for (const lf of data.links) {
      const li = document.createElement("li");
      const sev = lf.risk_score >= 50 ? "high" : lf.risk_score >= 25 ? "medium" : "info";
      li.className = `indicator-item sev-${sev}`;
      const row = document.createElement("div");
      row.className = "link-row";
      const left = document.createElement("div");
      const code = document.createElement("code");
      code.textContent = lf.url;
      const meta = document.createElement("div");
      meta.className = "muted";
      meta.textContent = `Domain: ${lf.registered_domain} • Risk: ${lf.risk_score}/100 (${lf.verdict_status})`;
      left.append(code, meta);
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "mini-btn";
      btn.textContent = "Inspect URL";
      btn.addEventListener("click", () => {
        document.getElementById("url-input").value = lf.url;
        switchTab("scanner");
        runScan(lf.url);
      });
      row.append(left, btn);
      li.appendChild(row);
      linksList.appendChild(li);
    }
    linksSec.classList.remove("hidden");
  } else {
    linksSec.classList.add("hidden");
  }

  attList.replaceChildren();
  if (data.attachments && data.attachments.length > 0) {
    for (const af of data.attachments) {
      const li = document.createElement("li");
      li.className = `indicator-item sev-${af.severity}`;
      const title = document.createElement("strong");
      title.textContent = af.filename;
      const desc = document.createElement("div");
      desc.textContent = af.reason;
      li.append(title, desc);
      attList.appendChild(li);
    }
    attSec.classList.remove("hidden");
  } else {
    attSec.classList.add("hidden");
  }

  if (data.official_report_channel && isSafeHttpUrl(data.official_report_channel)) {
    reportLink.href = data.official_report_channel;
    reportLink.classList.remove("hidden");
  } else {
    reportLink.classList.add("hidden");
  }

  noteEl.textContent = data.note || "";
  panel.classList.remove("hidden");

  if (data.risk_score >= 70) {
    setMascotMood("danger", `Phishing warning! That email scored ${data.risk_score}/100. Stay away from its links and attachments!`);
  } else if (data.risk_score >= 40) {
    setMascotMood("warn", `Be careful — that email has ${data.indicators.length} suspicious sign(s) (${data.risk_score}/100).`);
  } else {
    setMascotMood("safe", "No strong phishing warnings spotted in that email, though always stay alert!");
  }
}

for (const chip of document.querySelectorAll(".email-chip")) {
  chip.addEventListener("click", () => {
    const key = chip.getAttribute("data-scenario");
    const sc = EMAIL_SCENARIOS[key];
    if (!sc) return;
    document.getElementById("email-from").value = sc.from_header;
    document.getElementById("email-reply-to").value = sc.reply_to;
    document.getElementById("email-subject").value = sc.subject;
    document.getElementById("email-body").value = sc.body;
    document.getElementById("email-attachments").value = sc.attachments;
    document.getElementById("email-form").requestSubmit();
  });
}

document.getElementById("email-clear-btn").addEventListener("click", () => {
  document.getElementById("email-form").reset();
  document.getElementById("email-result").classList.add("hidden");
  document.getElementById("ocr-preview-box").classList.add("hidden");
  clearAlert(document.getElementById("email-privacy-banner"));
  clearAlert(document.getElementById("email-error"));
  setMascotMood("idle", "Cleared! Paste another email, upload a .eml file, or drop a screenshot.");
});

document.getElementById("email-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errEl = document.getElementById("email-error");
  const btn = document.getElementById("email-scan-btn");
  const resultEl = document.getElementById("email-result");

  clearAlert(errEl);
  btn.disabled = true;
  btn.textContent = "Analyzing…";
  setMascotMood("scanning", "Checking sender domain, Reply-To, urgency phrases, attachments, and embedded links…");

  const attachmentRaw = document.getElementById("email-attachments").value;
  const attachmentNames = attachmentRaw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  try {
    const res = await fetch(`${API_BASE}/scan/email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        from_header: document.getElementById("email-from").value.trim(),
        reply_to: document.getElementById("email-reply-to").value.trim(),
        subject: document.getElementById("email-subject").value.trim(),
        body: document.getElementById("email-body").value,
        attachment_names: attachmentNames,
      }),
    });
    const payload = await res.json();
    if (!res.ok) {
      resultEl.classList.add("hidden");
      setAlert(errEl, "error", payload.detail || "Could not analyze email.");
      return;
    }
    sessionScanCount += 1;
    document.getElementById("stat-scans").textContent = String(sessionScanCount);
    renderEmailResult(payload);
  } catch {
    resultEl.classList.add("hidden");
    setAlert(errEl, "error", "Could not reach the SafeClick API.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan Email";
  }
});

document.getElementById("eml-file-input").addEventListener("change", async (event) => {
  const file = event.target.files && event.target.files[0];
  if (!file) return;
  const errEl = document.getElementById("email-error");
  clearAlert(errEl);

  if (file.size > 2 * 1024 * 1024) {
    setAlert(errEl, "error", "File is too large for static preview (max 2 MB). Paste the email text instead.");
    return;
  }

  setMascotMood("scanning", `Reading '${file.name}' safely in read-only mode…`);
  try {
    const rawEml = await file.text();
    const res = await fetch(`${API_BASE}/scan/email/eml`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ raw_eml: rawEml }),
    });
    const payload = await res.json();
    if (!res.ok) {
      setAlert(errEl, "error", payload.detail || "Could not parse .eml file.");
      return;
    }
    sessionScanCount += 1;
    document.getElementById("stat-scans").textContent = String(sessionScanCount);
    document.getElementById("ocr-preview-box").classList.add("hidden");
    clearAlert(document.getElementById("email-privacy-banner"));
    renderEmailResult(payload);
  } catch {
    setAlert(errEl, "error", "Could not analyze .eml file.");
  }
});

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(new Error("Could not read file."));
    reader.readAsDataURL(file);
  });
}

document.getElementById("email-photo-input").addEventListener("change", async (event) => {
  const file = event.target.files && event.target.files[0];
  if (!file) return;

  const errEl = document.getElementById("email-error");
  const privacyEl = document.getElementById("email-privacy-banner");
  const ocrBox = document.getElementById("ocr-preview-box");
  const ocrText = document.getElementById("ocr-extracted-text");
  const resultEl = document.getElementById("email-result");

  clearAlert(errEl);
  clearAlert(privacyEl);
  ocrBox.classList.add("hidden");

  if (file.size > 20 * 1024 * 1024) {
    setAlert(errEl, "error", "Photo is too large (maximum 20 MB).");
    return;
  }

  setMascotMood("scanning", `Reading text from '${file.name}' locally on your Mac (never uploaded to any cloud)…`);
  try {
    const dataUrl = await fileToBase64(file);
    const res = await fetch(`${API_BASE}/scan/email/image`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ image_base64: dataUrl, filename: file.name }),
    });
    const payload = await res.json();
    if (!res.ok) {
      resultEl.classList.add("hidden");
      setAlert(errEl, "error", payload.detail || "Could not read text from that photo.");
      setMascotMood("unknown", "I couldn't read that photo clearly — try a sharper PNG/JPEG screenshot.");
      return;
    }

    ocrText.textContent = payload.extracted_text;
    ocrBox.classList.remove("hidden");

    if (payload.privacy_warning) {
      setAlert(privacyEl, "info", payload.privacy_warning);
    }

    sessionScanCount += 1;
    document.getElementById("stat-scans").textContent = String(sessionScanCount);
    renderEmailResult(payload.email_scan);
  } catch {
    resultEl.classList.add("hidden");
    setAlert(errEl, "error", "Could not reach the SafeClick OCR endpoint.");
  }
});

if (window.location.hash === "#email") {
  switchTab("email");
} else if (window.location.hash === "#social") {
  switchTab("social");
} else if (window.location.hash === "#admin") {
  switchTab("admin");
}

/* ============================================================
 * Module 7: Social / Instagram Impersonation Check
 * ============================================================ */

const SOCIAL_SCENARIOS = {
  creator_scam: {
    handle: "@techcreator_official_giveaway9921",
    compare: "@techcreator",
    display: "TechCreator Official Giveaways",
    bio: "DM for promo! Free giveaway — you won! Claim your prize via link in bio.",
    link: "https://google.com.fake-site.net/login",
  },
  brand_scam: {
    handle: "@paypa1_support_help",
    compare: "",
    display: "PayPal Customer Support",
    bio: "Need help? WhatsApp me or send OTP so we can unlock your account.",
    link: "https://paypa1.com/login",
  },
  normal_page: {
    handle: "@maya.bakes.chennai",
    compare: "",
    display: "Maya Home Bakery",
    bio: "Fresh sourdough and brownies baked every weekend in Chennai.",
    link: "https://my-local-bakery.example/menu",
  },
};

function renderSocialResult(data) {
  const panel = document.getElementById("social-result");
  const badge = document.getElementById("social-verdict-badge");
  const title = document.getElementById("social-username-title");
  const exp = document.getElementById("social-explanation");
  const scoreEl = document.getElementById("social-risk-score");
  const barFill = document.getElementById("social-score-bar-fill");
  const actionEl = document.getElementById("social-action");
  const listEl = document.getElementById("social-indicators-list");
  const reportLink = document.getElementById("social-official-report-link");
  const noteEl = document.getElementById("social-note");

  badge.className = `verdict-badge ${data.verdict_status}`;
  badge.textContent = VERDICT_LABELS[data.verdict_status] || data.verdict_status;
  title.textContent = `@${data.username}`;
  exp.textContent = data.explanation;
  scoreEl.textContent = String(data.risk_score);
  barFill.style.width = `${Math.min(100, Math.max(0, data.risk_score))}%`;
  barFill.style.background = scoreColor(data.risk_score, data.verdict_status);
  actionEl.textContent = data.recommended_action;

  listEl.replaceChildren();
  if (!data.indicators || data.indicators.length === 0) {
    const li = document.createElement("li");
    li.className = "indicator-item sev-info";
    li.textContent = "No impersonation or scam indicators found in the submitted details.";
    listEl.appendChild(li);
  } else {
    for (const ind of data.indicators) {
      const li = document.createElement("li");
      li.className = `indicator-item sev-${ind.severity}`;
      const head = document.createElement("div");
      head.className = "indicator-head";
      const code = document.createElement("span");
      code.className = "indicator-code";
      code.textContent = ind.code;
      const pts = document.createElement("span");
      pts.textContent = `${ind.severity.toUpperCase()} • +${ind.points}`;
      head.append(code, pts);
      const msg = document.createElement("div");
      msg.textContent = ind.message;
      li.append(head, msg);
      listEl.appendChild(li);
    }
  }

  if (data.official_report_channel && isSafeHttpUrl(data.official_report_channel) && data.risk_score >= 28) {
    reportLink.href = data.official_report_channel;
    reportLink.classList.remove("hidden");
  } else {
    reportLink.classList.add("hidden");
  }
  noteEl.textContent = data.note || "";
  panel.classList.remove("hidden");

  if (data.risk_score >= 55) {
    setMascotMood("warn", `Watch out for @${data.username}! Multiple impersonation/scam indicators showed up (${data.risk_score}/100).`);
  } else if (data.risk_score >= 28) {
    setMascotMood("unknown", `Double-check @${data.username} — a few caution signs showed up, though username similarity alone isn't proof.`);
  } else {
    setMascotMood("safe", `No strong impersonation signs found for @${data.username}. Stay alert with DMs anyway!`);
  }
}

for (const chip of document.querySelectorAll(".social-chip")) {
  chip.addEventListener("click", () => {
    const sc = SOCIAL_SCENARIOS[chip.getAttribute("data-social")];
    if (!sc) return;
    document.getElementById("social-handle").value = sc.handle;
    document.getElementById("social-compare").value = sc.compare;
    document.getElementById("social-display").value = sc.display;
    document.getElementById("social-bio").value = sc.bio;
    document.getElementById("social-link").value = sc.link;
    document.getElementById("social-form").requestSubmit();
  });
}

document.getElementById("social-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errEl = document.getElementById("social-error");
  const btn = document.getElementById("social-scan-btn");
  const resEl = document.getElementById("social-result");
  clearAlert(errEl);
  btn.disabled = true;
  btn.textContent = "Checking…";

  try {
    const res = await fetch(`${API_BASE}/scan/social-profile`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        platform: "instagram",
        username_or_url: document.getElementById("social-handle").value.trim(),
        compare_to_official_handle: document.getElementById("social-compare").value.trim() || null,
        display_name: document.getElementById("social-display").value.trim(),
        bio: document.getElementById("social-bio").value.trim(),
        external_url: document.getElementById("social-link").value.trim() || null,
      }),
    });
    const payload = await res.json();
    if (!res.ok) {
      resEl.classList.add("hidden");
      setAlert(errEl, "error", payload.detail || "Could not check profile.");
      return;
    }
    sessionScanCount += 1;
    document.getElementById("stat-scans").textContent = String(sessionScanCount);
    renderSocialResult(payload);
  } catch {
    resEl.classList.add("hidden");
    setAlert(errEl, "error", "Could not reach the SafeClick API.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Check Account Indicators";
  }
});

/* ============================================================
 * Stage 6: Admin Moderation Dashboard (in-memory bearer token)
 * ============================================================ */

let adminBearerToken = null;

function adminHeaders() {
  return {
    "Content-Type": "application/json",
    Authorization: `Bearer ${adminBearerToken}`,
  };
}

async function loadAdminDashboard() {
  if (!adminBearerToken) return;
  const statsGrid = document.getElementById("admin-stats-grid");
  const reportsBody = document.getElementById("admin-reports-tbody");
  const auditList = document.getElementById("admin-audit-list");

  const [statsRes, repRes, logRes] = await Promise.all([
    fetch(`${API_BASE}/admin/stats`, { headers: adminHeaders() }),
    fetch(`${API_BASE}/admin/reports?limit=30`, { headers: adminHeaders() }),
    fetch(`${API_BASE}/admin/audit-logs?limit=20`, { headers: adminHeaders() }),
  ]);

  if (statsRes.status === 401) {
    adminBearerToken = null;
    document.getElementById("admin-workspace").classList.add("hidden");
    document.getElementById("admin-login-form").classList.remove("hidden");
    setAlert(document.getElementById("admin-error"), "error", "Session expired. Please sign in again.");
    return;
  }

  const stats = await statsRes.json();
  const reports = await repRes.json();
  const logs = await logRes.json();

  statsGrid.replaceChildren();
  const pending = (stats.reports_by_status && stats.reports_by_status.pending) || 0;
  const accepted = (stats.reports_by_status && stats.reports_by_status.accepted) || 0;
  const confirmed = (stats.domains_by_status && stats.domains_by_status.confirmed) || 0;
  const totalScans = Object.values(stats.scans_by_verdict || {}).reduce((a, b) => a + b, 0);

  for (const [label, val] of [
    ["Verified Brands", stats.trusted_domains_count],
    ["Pending Reports", pending],
    ["Accepted Reports", accepted],
    ["Confirmed Threats", confirmed],
    ["Logged Scans", totalScans],
  ]) {
    const item = document.createElement("div");
    item.className = "meta-item";
    const l = document.createElement("span");
    l.className = "meta-label";
    l.textContent = label;
    const v = document.createElement("strong");
    v.className = "meta-value";
    v.textContent = String(val);
    item.append(l, v);
    statsGrid.appendChild(item);
  }

  reportsBody.replaceChildren();
  if (!reports.items || reports.items.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "muted";
    td.textContent = "No community reports in the queue yet.";
    tr.appendChild(td);
    reportsBody.appendChild(tr);
  } else {
    for (const r of reports.items) {
      const tr = document.createElement("tr");
      const c1 = document.createElement("td");
      c1.textContent = `#${r.id}`;
      const c2 = document.createElement("td");
      c2.className = "mono";
      c2.textContent = r.registered_domain;
      c2.title = r.submitted_url;
      const c3 = document.createElement("td");
      c3.textContent = r.category;
      const c4 = document.createElement("td");
      c4.textContent = r.status;
      const c5 = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "mod-btns";
      for (const actionStatus of ["accepted", "rejected"]) {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "mini-btn";
        b.textContent = actionStatus === "accepted" ? "Accept" : "Reject";
        b.addEventListener("click", async () => {
          await fetch(`${API_BASE}/admin/reports/${r.id}`, {
            method: "PATCH",
            headers: adminHeaders(),
            body: JSON.stringify({ status: actionStatus, moderator_note: `Set ${actionStatus} via dashboard` }),
          });
          loadAdminDashboard();
        });
        wrap.appendChild(b);
      }
      c5.appendChild(wrap);
      tr.append(c1, c2, c3, c4, c5);
      reportsBody.appendChild(tr);
    }
  }

  auditList.replaceChildren();
  if (!logs.items || logs.items.length === 0) {
    const li = document.createElement("li");
    li.className = "indicator-item sev-info";
    li.textContent = "No moderation actions logged yet.";
    auditList.appendChild(li);
  } else {
    for (const log of logs.items) {
      const li = document.createElement("li");
      li.className = "indicator-item sev-info";
      li.textContent = `${log.action} on ${log.target_type} #${log.target_id} (${log.created_at})`;
      auditList.appendChild(li);
    }
  }
}

document.getElementById("admin-login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const errEl = document.getElementById("admin-error");
  clearAlert(errEl);
  const username = document.getElementById("admin-username").value.trim();
  const password = document.getElementById("admin-password").value;

  try {
    const res = await fetch(`${API_BASE}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    const data = await res.json();
    if (!res.ok) {
      setAlert(errEl, "error", data.detail || "Login failed.");
      return;
    }
    adminBearerToken = data.access_token;
    document.getElementById("admin-password").value = "";
    document.getElementById("admin-login-form").classList.add("hidden");
    document.getElementById("admin-workspace").classList.remove("hidden");
    document.getElementById("admin-user-label").textContent = `Signed in as ${data.username} (${data.role})`;
    loadAdminDashboard();
  } catch {
    setAlert(errEl, "error", "Could not reach auth endpoint.");
  }
});

document.getElementById("admin-refresh-btn").addEventListener("click", loadAdminDashboard);
document.getElementById("admin-logout-btn").addEventListener("click", () => {
  adminBearerToken = null;
  document.getElementById("admin-workspace").classList.add("hidden");
  document.getElementById("admin-login-form").classList.remove("hidden");
});

document.getElementById("admin-override-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const fb = document.getElementById("admin-override-feedback");
  clearAlert(fb);
  const domain = document.getElementById("override-domain").value.trim();
  const status = document.getElementById("override-status").value;
  const riskScore = Number(document.getElementById("override-score").value || 0);

  const res = await fetch(`${API_BASE}/admin/domains/${encodeURIComponent(domain)}/verdict`, {
    method: "PUT",
    headers: adminHeaders(),
    body: JSON.stringify({ status, risk_score: riskScore, note: "Applied via moderation dashboard" }),
  });
  const data = await res.json();
  if (!res.ok) {
    setAlert(fb, "error", data.detail || "Could not update verdict.");
    return;
  }
  setAlert(fb, "success", `Updated ${data.registered_domain} -> ${data.status} (${data.risk_score}/100).`);
  loadAdminDashboard();
});
