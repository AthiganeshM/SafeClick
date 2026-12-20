/* SafeClick GitHub Pages static web app (100% client-side, XSS-safe). */

import { evaluateUrlOffline } from "./lib/domain_utils.js";

const THEME_KEY = "safeclick_theme";
const VERDICT_LABELS = {
  trusted_official: "Official Domain",
  benign: "Reviewed Benign",
  unknown: "Unknown Site",
  suspected: "Suspected Risk",
  verified: "Verified Threat",
  confirmed: "Confirmed Threat",
};

const QUIZ = [
  {
    prompt: "Which link actually belongs to Google?",
    options: [
      { label: "https://google.com.fake-site.net/login", correct: false },
      { label: "https://mail.google.com/mail/u/0/", correct: true },
      { label: "https://g00gle.com/account", correct: false },
    ],
    explanation: "Check the registered domain before the first single '/'. Only mail.google.com belongs to google.com!",
  },
  {
    prompt: "Where does a browser connect for https://google.com@evil.example/login ?",
    options: [
      { label: "google.com", correct: false },
      { label: "evil.example (before '@' is ignored as userinfo)", correct: true },
    ],
    explanation: "Text before '@' is a trick. Your browser connects straight to evil.example.",
  },
  {
    prompt: "Does the HTTPS padlock prove a site is owned by the real company?",
    options: [
      { label: "Yes — HTTPS proves company ownership", correct: false },
      { label: "No — HTTPS only encrypts traffic; phishing sites use it too", correct: true },
    ],
    explanation: "Always verify the registered domain, not just the padlock icon.",
  },
  {
    prompt: "Which site uses a visual lookalike trick against Microsoft?",
    options: [
      { label: "https://account.microsoft.com/", correct: false },
      { label: "https://rnicrosoft.com/verify", correct: true },
    ],
    explanation: "'rn' next to each other looks like 'm'! SafeClick detects it automatically.",
  },
];

let trustedBrands = [];
let scanCount = 0;
let qIdx = 0;
let qScore = 0;
let qAnswered = false;

function applyTheme(mode) {
  const m = mode === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", m);
  const btn = document.getElementById("theme-toggle-btn");
  btn.textContent = m === "light" ? "🌙 Dark" : "☀ Light";
}
try { applyTheme(localStorage.getItem(THEME_KEY) || "dark"); } catch { applyTheme("dark"); }
document.getElementById("theme-toggle-btn").addEventListener("click", () => {
  const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
  applyTheme(next);
  try { localStorage.setItem(THEME_KEY, next); } catch {}
});

function setMood(mood, msg) {
  document.getElementById("mascot-orb").className = `mascot-orb mood-${mood}`;
  document.getElementById("mascot-bubble").textContent = msg;
}

function isSafeHttp(raw) {
  try {
    const p = new URL(raw).protocol;
    return p === "http:" || p === "https:";
  } catch { return false; }
}

function scoreColor(score, verdict) {
  if (verdict === "trusted_official" || verdict === "benign") return "#22c55e";
  if (score >= 80 || verdict === "confirmed" || verdict === "verified") return "#ef4444";
  if (score >= 50) return "#f59e0b";
  if (score >= 25) return "#38bdf8";
  return "#64748b";
}

function switchTab(name) {
  for (const b of document.querySelectorAll(".tab-btn")) {
    const on = b.getAttribute("data-tab") === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", String(on));
  }
  for (const p of document.querySelectorAll(".tab-panel")) {
    p.classList.toggle("hidden", p.id !== `tab-${name}`);
  }
}
for (const b of document.querySelectorAll(".tab-btn")) {
  b.addEventListener("click", () => switchTab(b.getAttribute("data-tab")));
}

function renderAnatomy(rawUrl, data) {
  const box = document.getElementById("url-anatomy");
  box.replaceChildren();
  const add = (role, val, cls = "") => {
    const pill = document.createElement("div");
    pill.className = `part-pill ${cls}`.trim();
    const r = document.createElement("span"); r.className = "part-role"; r.textContent = role;
    const v = document.createElement("span"); v.className = "part-val"; v.textContent = val;
    pill.append(r, v); box.appendChild(pill);
  };
  let raw;
  try { raw = new URL(rawUrl); } catch { raw = new URL(data.normalized_url); }
  add("Scheme", `${data.scheme}://`);
  if (raw.username || raw.password) add("Ignored '@' Trick!", `${raw.username}@`, "role-spoof");
  if (data.hostname.endsWith(data.registered_domain) && data.hostname.length > data.registered_domain.length) {
    const sub = data.hostname.slice(0, data.hostname.length - data.registered_domain.length - 1);
    const spoof = data.indicators.some((i) => i.code.includes("SUBDOMAIN"));
    add(spoof ? "Decoy Subdomain" : "Subdomain", sub, spoof ? "role-spoof" : "");
  }
  const rc = data.verdict_status === "trusted_official" ? "role-reg-safe" : data.risk_score >= 25 ? "role-reg-warn" : "";
  add("Real Registered Domain", data.registered_domain, rc);
  const path = new URL(data.normalized_url).pathname;
  if (path && path !== "/") add("Path", path);
}

function runScan(rawUrl) {
  const err = document.getElementById("scan-error");
  const panel = document.getElementById("scan-result");
  err.classList.add("hidden");
  try {
    const data = evaluateUrlOffline(rawUrl, trustedBrands);
    scanCount += 1;
    document.getElementById("stat-scans").textContent = String(scanCount);
    const badge = document.getElementById("verdict-badge");
    badge.className = `verdict-badge ${data.verdict_status}`;
    badge.textContent = VERDICT_LABELS[data.verdict_status] || data.verdict_status;
    document.getElementById("result-domain").textContent = data.registered_domain;
    document.getElementById("result-explanation").textContent = data.explanation;
    document.getElementById("risk-score").textContent = String(data.risk_score);
    const fill = document.getElementById("score-bar-fill");
    fill.style.width = `${data.risk_score}%`;
    fill.style.background = scoreColor(data.risk_score, data.verdict_status);
    document.getElementById("recommended-action").textContent = data.recommended_action;
    renderAnatomy(rawUrl, data);

    const list = document.getElementById("indicators-list");
    list.replaceChildren();
    if (!data.indicators.length) {
      const li = document.createElement("li"); li.className = "indicator-item sev-info";
      li.textContent = "No suspicious indicators found."; list.appendChild(li);
    } else {
      for (const i of data.indicators) {
        const li = document.createElement("li"); li.className = `indicator-item sev-${i.severity}`;
        li.textContent = `${i.code} (+${i.points}): ${i.message}`; list.appendChild(li);
      }
    }
    const rLink = document.getElementById("official-report-link");
    if (data.official_report_channel && isSafeHttp(data.official_report_channel) && !data.is_official) {
      rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
    } else { rLink.classList.add("hidden"); }
    document.getElementById("honesty-note").textContent = data.note || "";
    panel.classList.remove("hidden");

    if (data.verdict_status === "trusted_official") setMood("safe", `All clear! '${data.registered_domain}' is in our verified official list.`);
    else if (data.risk_score >= 25) setMood("warn", `Heads up! '${data.registered_domain}' looks suspicious (${data.risk_score}/100).`);
    else setMood("unknown", `Unfamiliar site '${data.registered_domain}' — no threat signs found.`);
  } catch (e) {
    panel.classList.add("hidden");
    err.textContent = e instanceof Error ? e.message : "Enter a valid http:// or https:// URL.";
    err.classList.remove("hidden");
  }
}

document.getElementById("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const v = document.getElementById("url-input").value.trim();
  if (v) runScan(v);
});
for (const c of document.querySelectorAll(".presets .chip[data-url]")) {
  c.addEventListener("click", () => {
    const u = c.getAttribute("data-url");
    document.getElementById("url-input").value = u;
    runScan(u);
  });
}

function renderQuiz() {
  const q = QUIZ[qIdx];
  qAnswered = false;
  const fb = document.getElementById("quiz-feedback");
  fb.classList.add("hidden");
  document.getElementById("quiz-next-btn").classList.add("hidden");
  document.getElementById("quiz-restart-btn").classList.add("hidden");
  document.getElementById("quiz-step-label").textContent = `Question ${qIdx + 1} of ${QUIZ.length}`;
  document.getElementById("quiz-progress-fill").style.width = `${((qIdx + 1) / QUIZ.length) * 100}%`;
  document.getElementById("quiz-prompt").textContent = q.prompt;
  const opts = document.getElementById("quiz-options"); opts.replaceChildren();
  for (const o of q.options) {
    const b = document.createElement("button"); b.type = "button"; b.className = "quiz-option"; b.textContent = o.label;
    b.addEventListener("click", () => {
      if (qAnswered) return; qAnswered = true;
      for (const all of opts.querySelectorAll("button")) all.disabled = true;
      if (o.correct) { b.classList.add("correct"); qScore += 1; fb.className = "alert success"; fb.textContent = `Nice catch! ${q.explanation}`; }
      else { b.classList.add("wrong"); fb.className = "alert error"; fb.textContent = `Good try! ${q.explanation}`; }
      document.getElementById("stat-quiz").textContent = `${qScore}/${QUIZ.length}`;
      if (qIdx < QUIZ.length - 1) document.getElementById("quiz-next-btn").classList.remove("hidden");
      else document.getElementById("quiz-restart-btn").classList.remove("hidden");
    });
    opts.appendChild(b);
  }
}
document.getElementById("quiz-next-btn").addEventListener("click", () => { qIdx += 1; renderQuiz(); });
document.getElementById("quiz-restart-btn").addEventListener("click", () => {
  qIdx = 0; qScore = 0; document.getElementById("stat-quiz").textContent = `0/${QUIZ.length}`; renderQuiz();
});

async function init() {
  const res = await fetch("./data/trusted_snapshot.json");
  trustedBrands = await res.json();
  document.getElementById("stat-brands").textContent = String(trustedBrands.length);
  const tb = document.getElementById("brands-tbody"); tb.replaceChildren();
  for (const b of trustedBrands) {
    const tr = document.createElement("tr");
    const td1 = document.createElement("td"); td1.textContent = b.company_name;
    const td2 = document.createElement("td"); td2.className = "mono"; td2.textContent = b.registered_domain;
    const td3 = document.createElement("td");
    if (b.official_report_url && isSafeHttp(b.official_report_url)) {
      const a = document.createElement("a"); a.href = b.official_report_url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.textContent = "Official Link ↗"; td3.appendChild(a);
    } else { const s = document.createElement("span"); s.className = "muted"; s.textContent = "None verified"; td3.appendChild(s); }
    const td4 = document.createElement("td");
    const btn = document.createElement("button"); btn.type = "button"; btn.className = "mini-btn"; btn.textContent = "Scan";
    btn.addEventListener("click", () => { const u = `https://${b.registered_domain}/`; document.getElementById("url-input").value = u; switchTab("scanner"); runScan(u); });
    td4.appendChild(btn); tr.append(td1, td2, td3, td4); tb.appendChild(tr);
  }
  renderQuiz();
}
init();
