/* SafeClick GitHub Pages full client-side app (URL, Email, .eml, Social, Quiz). */

import { evaluateUrlOffline } from "./lib/domain_utils.js";
import {
  evaluateEmailOffline,
  evaluateSocialProfileOffline,
  parseRawEmlClient,
} from "./lib/email_social.js";

const THEME_KEY = "safeclick_theme";
const VERDICT_LABELS = {
  trusted_official: "Official Domain",
  benign: "Reviewed Benign",
  unknown: "Unknown Site",
  suspected: "Suspected Risk",
  verified: "Verified Threat",
  confirmed: "Confirmed Threat",
};

const EMAIL_SCENARIOS = {
  sponsorship: {
    from_header: "YouTube Creator Deals <partners@promo-collab-offer.example>",
    reply_to: "payouts@fast-wire-reply.example",
    subject: "Paid Partnership Sponsorship Offer — Download Media Kit",
    body: "Hi Creator! Brand collaboration with YouTube Partner monetization bonuses. Act now and download within 24 hours: https://youtube-partner-bonus.example/login",
    attachments: "Sponsorship_Offer.pdf.exe, media_kit.zip",
  },
  google_alert: {
    from_header: "Google Security <notice@security-check-mail.example>",
    reply_to: "helpdesk@collector-inbox.example",
    subject: "Final Warning: account suspended — verify within 24 hours",
    body: "Unusual sign-in detected! Click immediately to confirm your identity: https://google.com.fake-site.net/login",
    attachments: "",
  },
  reddit_real: {
    from_header: "Reddit <noreply@redditmail.com>",
    reply_to: "",
    subject: "u/name2sayMKD replied to your post in r/learncybersecurity",
    body: "Can you share your daily plan of learning linux server?",
    attachments: "",
  },
};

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
  document.getElementById("theme-toggle-btn").textContent = m === "light" ? "🌙 Dark" : "☀ Light";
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

function bumpScans() {
  scanCount += 1;
  document.getElementById("stat-scans").textContent = String(scanCount);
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

function fillIndicators(listEl, indicators, emptyMsg) {
  listEl.replaceChildren();
  if (!indicators || !indicators.length) {
    const li = document.createElement("li");
    li.className = "indicator-item sev-info";
    li.textContent = emptyMsg;
    listEl.appendChild(li);
    return;
  }
  for (const ind of indicators) {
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

function runUrlScan(rawUrl) {
  const err = document.getElementById("scan-error");
  const panel = document.getElementById("scan-result");
  err.classList.add("hidden");
  try {
    const data = evaluateUrlOffline(rawUrl, trustedBrands);
    bumpScans();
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
    fillIndicators(document.getElementById("indicators-list"), data.indicators, "No suspicious indicators found.");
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
  if (v) runUrlScan(v);
});
for (const c of document.querySelectorAll(".url-chip[data-url]")) {
  c.addEventListener("click", () => {
    const u = c.getAttribute("data-url");
    document.getElementById("url-input").value = u;
    runUrlScan(u);
  });
}

/* Email Scanner (pure browser JS) */
function renderEmailResult(data) {
  const priv = document.getElementById("email-privacy-banner");
  if (data.redacted_count > 0) {
    priv.textContent = `Privacy protection: SafeClick redacted ${data.redacted_count} possible password/OTP/secret value(s). Never paste real passwords or OTPs.`;
    priv.classList.remove("hidden");
  } else {
    priv.classList.add("hidden");
  }

  const banner = document.getElementById("email-warning-banner");
  if (data.risk_score >= 70) {
    banner.className = "warning-banner";
    banner.textContent = "WARNING: High phishing risk detected! Do not click links, reply, or open attachments.";
    banner.classList.remove("hidden");
  } else if (data.risk_score >= 40) {
    banner.className = "warning-banner amber";
    banner.textContent = "CAUTION: Multiple phishing or impersonation signs detected. Verify independently.";
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }

  const badge = document.getElementById("email-verdict-badge");
  badge.className = `verdict-badge ${data.verdict_status}`;
  badge.textContent = VERDICT_LABELS[data.verdict_status] || data.verdict_status;
  document.getElementById("email-sender-title").textContent = data.sender_address || data.sender_domain || "Submitted Email";
  document.getElementById("email-explanation").textContent = data.explanation;
  document.getElementById("email-risk-score").textContent = String(data.risk_score);
  const fill = document.getElementById("email-score-bar-fill");
  fill.style.width = `${data.risk_score}%`;
  fill.style.background = scoreColor(data.risk_score, data.verdict_status);
  document.getElementById("email-action").textContent = data.recommended_action;
  fillIndicators(document.getElementById("email-indicators-list"), data.indicators, "No phishing indicators found.");

  const linksSec = document.getElementById("email-links-section");
  const linksList = document.getElementById("email-links-list");
  linksList.replaceChildren();
  if (data.links.length) {
    for (const lf of data.links) {
      const li = document.createElement("li");
      li.className = `indicator-item sev-${lf.risk_score >= 50 ? "high" : lf.risk_score >= 25 ? "medium" : "info"}`;
      const row = document.createElement("div"); row.className = "link-row";
      const left = document.createElement("div");
      const code = document.createElement("code"); code.textContent = lf.url;
      const meta = document.createElement("div"); meta.className = "muted";
      meta.textContent = `Domain: ${lf.registered_domain} • Risk: ${lf.risk_score}/100 (${lf.verdict_status})`;
      left.append(code, meta);
      const btn = document.createElement("button"); btn.type = "button"; btn.className = "mini-btn"; btn.textContent = "Inspect URL";
      btn.addEventListener("click", () => { document.getElementById("url-input").value = lf.url; switchTab("scanner"); runUrlScan(lf.url); });
      row.append(left, btn); li.appendChild(row); linksList.appendChild(li);
    }
    linksSec.classList.remove("hidden");
  } else linksSec.classList.add("hidden");

  const attSec = document.getElementById("email-attachments-section");
  const attList = document.getElementById("email-attachments-list");
  attList.replaceChildren();
  if (data.attachments.length) {
    for (const af of data.attachments) {
      const li = document.createElement("li"); li.className = `indicator-item sev-${af.severity}`;
      const st = document.createElement("strong"); st.textContent = af.filename;
      const d = document.createElement("div"); d.textContent = af.reason;
      li.append(st, d); attList.appendChild(li);
    }
    attSec.classList.remove("hidden");
  } else attSec.classList.add("hidden");

  const rLink = document.getElementById("email-official-report-link");
  if (data.official_report_channel && isSafeHttp(data.official_report_channel)) {
    rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
  } else rLink.classList.add("hidden");

  document.getElementById("email-note").textContent = data.note || "";
  document.getElementById("email-result").classList.remove("hidden");

  if (data.risk_score >= 70) setMood("danger", `Phishing warning! That email scored ${data.risk_score}/100.`);
  else if (data.risk_score >= 40) setMood("warn", `Caution! ${data.indicators.length} suspicious sign(s) detected.`);
  else setMood("safe", "No strong phishing warnings spotted in that email.");
}

for (const c of document.querySelectorAll(".email-chip")) {
  c.addEventListener("click", () => {
    const sc = EMAIL_SCENARIOS[c.getAttribute("data-email")];
    if (!sc) return;
    document.getElementById("email-from").value = sc.from_header;
    document.getElementById("email-reply-to").value = sc.reply_to;
    document.getElementById("email-subject").value = sc.subject;
    document.getElementById("email-body").value = sc.body;
    document.getElementById("email-attachments").value = sc.attachments;
    document.getElementById("email-form").requestSubmit();
  });
}

document.getElementById("email-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const atts = document.getElementById("email-attachments").value.split(",").map((s) => s.trim()).filter(Boolean);
  const res = evaluateEmailOffline({
    from_header: document.getElementById("email-from").value.trim(),
    reply_to: document.getElementById("email-reply-to").value.trim(),
    subject: document.getElementById("email-subject").value.trim(),
    body: document.getElementById("email-body").value,
    attachment_names: atts,
  }, trustedBrands);
  bumpScans();
  renderEmailResult(res);
});

document.getElementById("email-clear-btn").addEventListener("click", () => {
  document.getElementById("email-form").reset();
  document.getElementById("email-result").classList.add("hidden");
  document.getElementById("email-privacy-banner").classList.add("hidden");
});

document.getElementById("eml-file-input").addEventListener("change", async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  const raw = await file.text();
  const parsed = parseRawEmlClient(raw);
  document.getElementById("email-from").value = parsed.from_header;
  document.getElementById("email-reply-to").value = parsed.reply_to;
  document.getElementById("email-subject").value = parsed.subject;
  document.getElementById("email-body").value = parsed.body;
  document.getElementById("email-attachments").value = parsed.attachment_names.join(", ");
  const res = evaluateEmailOffline(parsed, trustedBrands);
  bumpScans();
  renderEmailResult(res);
});

/* Social Check (pure browser JS) */
function renderSocialResult(data) {
  const badge = document.getElementById("social-verdict-badge");
  badge.className = `verdict-badge ${data.verdict_status}`;
  badge.textContent = VERDICT_LABELS[data.verdict_status] || data.verdict_status;
  document.getElementById("social-username-title").textContent = `@${data.username}`;
  document.getElementById("social-explanation").textContent = data.explanation;
  document.getElementById("social-risk-score").textContent = String(data.risk_score);
  const fill = document.getElementById("social-score-bar-fill");
  fill.style.width = `${data.risk_score}%`;
  fill.style.background = scoreColor(data.risk_score, data.verdict_status);
  document.getElementById("social-action").textContent = data.recommended_action;
  fillIndicators(document.getElementById("social-indicators-list"), data.indicators, "No impersonation indicators found.");
  const rLink = document.getElementById("social-official-report-link");
  if (data.official_report_channel && isSafeHttp(data.official_report_channel) && data.risk_score >= 28) {
    rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
  } else rLink.classList.add("hidden");
  document.getElementById("social-note").textContent = data.note || "";
  document.getElementById("social-result").classList.remove("hidden");

  if (data.risk_score >= 55) setMood("warn", `Watch out for @${data.username}! Multiple scam indicators (${data.risk_score}/100).`);
  else setMood("safe", `No strong impersonation signs found for @${data.username}.`);
}

for (const c of document.querySelectorAll(".social-chip")) {
  c.addEventListener("click", () => {
    const sc = SOCIAL_SCENARIOS[c.getAttribute("data-social")];
    if (!sc) return;
    document.getElementById("social-handle").value = sc.handle;
    document.getElementById("social-compare").value = sc.compare;
    document.getElementById("social-display").value = sc.display;
    document.getElementById("social-bio").value = sc.bio;
    document.getElementById("social-link").value = sc.link;
    document.getElementById("social-form").requestSubmit();
  });
}

document.getElementById("social-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const err = document.getElementById("social-error");
  err.classList.add("hidden");
  try {
    const res = evaluateSocialProfileOffline({
      username_or_url: document.getElementById("social-handle").value.trim(),
      compare_to_official_handle: document.getElementById("social-compare").value.trim(),
      display_name: document.getElementById("social-display").value.trim(),
      bio: document.getElementById("social-bio").value.trim(),
      external_url: document.getElementById("social-link").value.trim(),
    }, trustedBrands);
    bumpScans();
    renderSocialResult(res);
  } catch (ex) {
    err.textContent = ex instanceof Error ? ex.message : "Enter a valid username.";
    err.classList.remove("hidden");
  }
});

/* Quiz */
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
    btn.addEventListener("click", () => { const u = `https://${b.registered_domain}/`; document.getElementById("url-input").value = u; switchTab("scanner"); runUrlScan(u); });
    td4.appendChild(btn); tr.append(td1, td2, td3, td4); tb.appendChild(tr);
  }
  renderQuiz();
  if (window.location.hash === "#email") switchTab("email");
  else if (window.location.hash === "#social") switchTab("social");
}
init();
