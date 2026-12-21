/* SafeClick Local FastAPI Web UI — Lovable Risk Radar design + full backend features.
 * Strictly XSS-safe: uses textContent / DOM creation only (zero innerHTML / eval).
 */

const API_BASE = "/api/v1";
const THEME_KEY = "safeclick_theme";
const RING_CIRC = 2 * Math.PI * 42;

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
    subject: "Final Warning: Your account suspended — verify within 24 hours",
    body: "Unusual sign-in detected on your account. Urgent action required! Click immediately to verify your identity: https://google.com.fake-site.net/login",
    attachments: "",
  },
  harmless: {
    from_header: "Alex Rivera <alex@local-bakery-team.example>",
    reply_to: "",
    subject: "Weekend coffee catch-up",
    body: "Hey! Free to grab coffee near the park on Saturday afternoon?",
    attachments: "directions.txt",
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
    explanation: "Check the registered domain before the first single '/'. Only mail.google.com belongs to google.com.",
  },
  {
    prompt: "Where does a browser connect for https://google.com@evil.example/login ?",
    options: [
      { label: "google.com", correct: false },
      { label: "evil.example (text before '@' is ignored)", correct: true },
    ],
    explanation: "Text before '@' is userinfo. The browser connects straight to evil.example.",
  },
  {
    prompt: "Does the HTTPS padlock prove a site is owned by the real company?",
    options: [
      { label: "Yes — HTTPS always proves ownership", correct: false },
      { label: "No — HTTPS only encrypts traffic", correct: true },
    ],
    explanation: "Always verify the registered domain, not just the padlock icon.",
  },
  {
    prompt: "Which site uses a visual lookalike trick against Microsoft?",
    options: [
      { label: "https://account.microsoft.com/", correct: false },
      { label: "https://rnicrosoft.com/verify", correct: true },
    ],
    explanation: "'rn' next to each other looks like 'm' in many fonts.",
  },
  {
    prompt: "Which attachment in a sponsorship email is most dangerous?",
    options: [
      { label: "Brand_Brief.txt", correct: false },
      { label: "Sponsorship_Offer.pdf.exe", correct: true },
      { label: "Channel_Schedule.ics", correct: false },
    ],
    explanation: "Double extensions like '.pdf.exe' hide an executable program behind a harmless document name.",
  },
  {
    prompt: "Which sender address is an official Reddit notification?",
    options: [
      { label: "Reddit <noreply@redditmail.com>", correct: true },
      { label: "Reddit Support <help@reddit-prize-claim.example>", correct: false },
    ],
    explanation: "redditmail.com is Reddit's real notification mail domain; unrelated lookalike domains are red flags.",
  },
  {
    prompt: "What does a mismatched Reply-To domain usually signal in an email?",
    options: [
      { label: "Your reply may be redirected to an attacker's inbox", correct: true },
      { label: "The email is automatically encrypted", correct: false },
    ],
    explanation: "Phishers spoof the From display name and point Reply-To to a separate mailbox they control.",
  },
  {
    prompt: "Which PayPal address uses a digit-lookalike phishing trick?",
    options: [
      { label: "https://www.paypal.com/signin", correct: false },
      { label: "https://paypa1.com/login", correct: true },
    ],
    explanation: "Attackers swap the letter 'l' for the digit '1' so the URL looks genuine at a glance.",
  },
  {
    prompt: "What should you do with an unknown small bakery website that shows zero warning signs?",
    options: [
      { label: "Block it immediately as malicious", correct: false },
      { label: "Treat it as unknown — unfamiliar does not automatically mean dangerous", correct: true },
    ],
    explanation: "SafeClick separates 'unknown' from 'suspected' or 'confirmed' to avoid false positives.",
  },
  {
    prompt: "Which Instagram bio strongly suggests an impersonation scam?",
    options: [
      { label: "Fresh sourdough baked every weekend in Chennai.", correct: false },
      { label: "Official backup! DM for giveaway — send OTP to claim prize.", correct: true },
    ],
    explanation: "Real brands never ask for your OTP or password via DMs or backup giveaway accounts.",
  },
];

let lastScannedUrl = "";
let adminBearerToken = null;
let qIdx = 0;
let qScore = 0;
let qAnswered = false;

function tierForScore(score, verdict) {
  if (verdict === "trusted_official" || verdict === "benign") {
    return { key: "safe", label: "NO WARNING SIGNS", headline: "Verified official domain", icon: "✓", colorVar: "var(--lvl-safe)" };
  }
  if (score >= 90 || verdict === "confirmed") {
    return { key: "critical", label: "CRITICAL RISK", headline: "Do not proceed", icon: "✕", colorVar: "var(--lvl-critical)" };
  }
  if (score >= 70 || verdict === "verified") {
    return { key: "high", label: "HIGH RISK", headline: "Strong warning signs found", icon: "!", colorVar: "var(--lvl-high)" };
  }
  if (score >= 40) {
    return { key: "medium", label: "MEDIUM RISK", headline: "Check carefully before continuing", icon: "!", colorVar: "var(--lvl-medium)" };
  }
  if (score >= 20) {
    return { key: "low", label: "LOW RISK", headline: "A small thing to notice", icon: "i", colorVar: "var(--lvl-low)" };
  }
  return { key: "safe", label: "NO WARNING SIGNS", headline: "Nothing suspicious noticed", icon: "✓", colorVar: "var(--lvl-safe)" };
}

function updateRing(circleId, scoreId, score, colorVar) {
  const circle = document.getElementById(circleId);
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  circle.style.stroke = colorVar;
  circle.style.strokeDashoffset = String(RING_CIRC * (1 - clamped / 100));
  document.getElementById(scoreId).textContent = String(clamped);
}

function updateScale(tierKey) {
  for (const seg of document.querySelectorAll("#risk-scale .scale-seg")) {
    seg.classList.toggle("active", seg.getAttribute("data-tier") === tierKey);
  }
}

function applyTheme(mode) {
  const m = mode === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", m);
  document.getElementById("theme-toggle-btn").textContent = m === "light" ? "🌙" : "☀";
}
try { applyTheme(localStorage.getItem(THEME_KEY) || "dark"); } catch { applyTheme("dark"); }
document.getElementById("theme-toggle-btn").addEventListener("click", () => {
  const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
  applyTheme(next);
  try { localStorage.setItem(THEME_KEY, next); } catch {}
});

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

function isSafeHttp(raw) {
  try {
    const p = new URL(raw).protocol;
    return p === "http:" || p === "https:";
  } catch { return false; }
}

function normalizeUserUrlInput(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  if (!trimmed.includes("://") && /^[a-z0-9.-]+\.[a-z]{2,}/i.test(trimmed)) {
    return `https://${trimmed}`;
  }
  return trimmed;
}

function getOrCreateReporterId() {
  const key = "safeclick_anon_reporter_id";
  try {
    let existing = localStorage.getItem(key);
    if (!existing) {
      const rand = crypto.randomUUID ? crypto.randomUUID() : String(Date.now());
      existing = `web-${rand}`;
      localStorage.setItem(key, existing);
    }
    return existing;
  } catch { return "web-anonymous"; }
}

function setAlert(el, kind, msg) {
  el.className = `alert ${kind}`;
  el.textContent = msg;
  el.classList.remove("hidden");
}
function clearAlert(el) {
  el.classList.add("hidden");
  el.textContent = "";
}

function fillReasonList(listEl, indicators, emptyMsg) {
  listEl.replaceChildren();
  if (!indicators || !indicators.length) {
    const li = document.createElement("li"); li.className = "reason-row";
    const span = document.createElement("span"); span.textContent = emptyMsg;
    li.appendChild(span); listEl.appendChild(li);
    return;
  }
  for (const ind of indicators) {
    const li = document.createElement("li"); li.className = "reason-row";
    const msg = document.createElement("span"); msg.textContent = ind.message;
    const pts = document.createElement("span"); pts.className = "pts-pill";
    pts.textContent = ind.points > 0 ? `+${ind.points}` : "INFO";
    li.append(msg, pts); listEl.appendChild(li);
  }
}

function renderAnatomy(rawUrl, data) {
  const box = document.getElementById("url-anatomy"); box.replaceChildren();
  const add = (role, val, cls = "") => {
    const pill = document.createElement("div"); pill.className = `part-pill ${cls}`.trim();
    const r = document.createElement("span"); r.className = "part-role"; r.textContent = role;
    const v = document.createElement("span"); v.className = "part-val"; v.textContent = val;
    pill.append(r, v); box.appendChild(pill);
  };
  let raw;
  try { raw = new URL(rawUrl); } catch { raw = new URL(data.normalized_url); }
  add("Scheme", `${data.scheme}://`);
  if (raw.username || raw.password) add("Ignored '@' trick", `${raw.username}@`, "role-spoof");
  if (data.hostname.endsWith(data.registered_domain) && data.hostname.length > data.registered_domain.length) {
    const sub = data.hostname.slice(0, data.hostname.length - data.registered_domain.length - 1);
    const spoof = data.indicators.some((i) => i.code.includes("SUBDOMAIN"));
    add(spoof ? "Decoy subdomain" : "Subdomain", sub, spoof ? "role-spoof" : "");
  }
  const rc = data.verdict_status === "trusted_official" ? "role-reg-safe" : data.risk_score >= 40 ? "role-reg-warn" : "";
  add("Real owner domain", data.registered_domain, rc);
  const path = new URL(data.normalized_url).pathname;
  if (path && path !== "/") add("Path", path);
}

async function checkHealth() {
  const pill = document.getElementById("health-pill");
  try {
    const res = await fetch(`${API_BASE}/health`);
    const data = await res.json();
    pill.textContent = data.database_ok ? `API Online v${data.version}` : "DB Degraded";
    pill.className = data.database_ok ? "health-pill ok" : "health-pill bad";
  } catch {
    pill.textContent = "API Offline";
    pill.className = "health-pill bad";
  }
}

async function loadTrustedDomains() {
  const tb = document.getElementById("brands-tbody");
  try {
    const res = await fetch(`${API_BASE}/trusted-domains`);
    const data = await res.json();
    document.getElementById("stat-brands").textContent = String(data.count ?? 0);
    tb.replaceChildren();
    for (const b of data.items || []) {
      const tr = document.createElement("tr");
      const td1 = document.createElement("td"); td1.textContent = b.company_name;
      const td2 = document.createElement("td"); td2.className = "mono"; td2.textContent = b.registered_domain;
      const td3 = document.createElement("td");
      if (b.official_report_url && isSafeHttp(b.official_report_url)) {
        const a = document.createElement("a"); a.href = b.official_report_url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.textContent = "Official link ↗"; td3.appendChild(a);
      } else { const s = document.createElement("span"); s.className = "muted"; s.textContent = "None verified"; td3.appendChild(s); }
      const td4 = document.createElement("td");
      const btn = document.createElement("button"); btn.type = "button"; btn.className = "mini-btn"; btn.textContent = "Scan";
      btn.addEventListener("click", () => { const u = `https://${b.registered_domain}`; document.getElementById("url-input").value = u; switchTab("scanner"); runScan(u); });
      td4.appendChild(btn); tr.append(td1, td2, td3, td4); tb.appendChild(tr);
    }
  } catch {
    tb.replaceChildren();
  }
}

async function runScan(rawInput) {
  const url = normalizeUserUrlInput(rawInput);
  const errEl = document.getElementById("scan-error");
  const panel = document.getElementById("scan-result");
  const btn = document.getElementById("scan-btn");
  clearAlert(errEl);
  btn.disabled = true;
  btn.textContent = "Scanning…";

  try {
    const res = await fetch(`${API_BASE}/scan/url`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, source: "manual_scan" }),
    });
    const data = await res.json();
    if (!res.ok) {
      panel.classList.add("hidden");
      setAlert(errEl, "error", data.detail || "Could not scan address.");
      return;
    }

    lastScannedUrl = data.normalized_url;
    const tier = tierForScore(data.risk_score, data.verdict_status);
    document.getElementById("result-banner").className = `result-banner tier-${tier.key}`;
    const warnBanner = document.getElementById("url-warning-banner");
    if (data.verdict_status === "confirmed" || data.verdict_status === "verified" || data.risk_score >= 70) {
      warnBanner.className = "warning-banner url-warning-top";
      warnBanner.textContent = data.matched_brand && !data.is_official
        ? `⚠ WARNING: Unauthorized website! '${data.registered_domain}' is NOT the official ${data.matched_brand.company_name} site. Do not enter passwords or download files.`
        : `⚠ WARNING: High-risk or unauthorized website detected ('${data.registered_domain}'). Do not enter passwords or download files.`;
      warnBanner.classList.remove("hidden");
    } else if (data.risk_score >= 25 || (data.matched_brand && !data.is_official)) {
      warnBanner.className = "warning-banner amber url-warning-top";
      warnBanner.textContent = data.matched_brand && !data.is_official
        ? `⚠ CAUTION: '${data.registered_domain}' is NOT the official ${data.matched_brand.company_name} website (${data.matched_brand.official_domain}). Verify before clicking or signing in.`
        : `⚠ CAUTION: Suspicious signs detected on '${data.registered_domain}'. Verify this website before continuing.`;
      warnBanner.classList.remove("hidden");
    } else {
      warnBanner.classList.add("hidden");
    }
    const iconBox = document.getElementById("tier-icon-box");
    iconBox.className = `tier-icon-box tier-${tier.key}-text`;
    iconBox.textContent = tier.icon;
    const eyebrow = document.getElementById("tier-eyebrow");
    eyebrow.className = `tier-eyebrow tier-${tier.key}-text`;
    eyebrow.textContent = tier.label;
    document.getElementById("result-headline").textContent = tier.headline;
    document.getElementById("result-domain-mono").textContent = data.registered_domain;

    updateRing("ring-progress", "risk-score", data.risk_score, tier.colorVar);
    updateScale(tier.key);
    fillReasonList(document.getElementById("indicators-list"), data.indicators, "No warning signs were found in this web address.");
    document.getElementById("what-to-do").textContent = data.matched_brand && !data.is_official
      ? `What to do: Be careful. If you wanted ${data.matched_brand.company_name}, open ${data.matched_brand.official_domain} directly instead.`
      : `What to do: ${data.explanation}`;
    renderAnatomy(url, data);

    document.getElementById("meta-owner").textContent = data.registered_domain;
    document.getElementById("meta-brand").textContent = data.matched_brand ? data.matched_brand.company_name : "None";
    document.getElementById("meta-status").textContent = data.verdict_status.replaceAll("_", " ");
    document.getElementById("meta-confidence").textContent = `${Math.round(data.confidence * 100)}%`;
    document.getElementById("meta-reports").textContent = String(data.pending_report_count ?? 0);
    document.getElementById("honesty-note").textContent = data.note || "";

    const rLink = document.getElementById("official-report-link");
    if (data.official_report_channel && isSafeHttp(data.official_report_channel) && !data.is_official) {
      rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
    } else rLink.classList.add("hidden");

    panel.classList.remove("hidden");
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch {
    panel.classList.add("hidden");
    setAlert(errEl, "error", "Could not reach SafeClick API. Check that uvicorn is running.");
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan address";
  }
}

document.getElementById("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  runScan(document.getElementById("url-input").value);
});
for (const c of document.querySelectorAll(".url-chip[data-url]")) {
  c.addEventListener("click", () => {
    const u = c.getAttribute("data-url");
    document.getElementById("url-input").value = u;
    runScan(u);
  });
}
document.getElementById("copy-url-btn").addEventListener("click", async () => {
  if (!lastScannedUrl) return;
  try {
    await navigator.clipboard.writeText(lastScannedUrl);
    const b = document.getElementById("copy-url-btn");
    b.textContent = "Copied!";
    setTimeout(() => { b.textContent = "Copy clean URL"; }, 1400);
  } catch {}
});
document.getElementById("prefill-report-btn").addEventListener("click", () => {
  if (lastScannedUrl) {
    document.getElementById("report-url").value = lastScannedUrl;
    switchTab("report");
  }
});

/* Email + .eml + OCR */
function renderEmailResult(data) {
  const tier = tierForScore(data.risk_score, data.verdict_status);
  document.getElementById("email-banner").className = `result-banner tier-${tier.key}`;
  const iconBox = document.getElementById("email-icon-box");
  iconBox.className = `tier-icon-box tier-${tier.key}-text`;
  iconBox.textContent = tier.icon;
  const eye = document.getElementById("email-eyebrow");
  eye.className = `tier-eyebrow tier-${tier.key}-text`;
  eye.textContent = tier.label;
  document.getElementById("email-headline").textContent = tier.headline;
  document.getElementById("email-sender-title").textContent = data.sender_address || data.sender_domain || "Submitted email";
  updateRing("email-ring-progress", "email-risk-score", data.risk_score, tier.colorVar);

  const wb = document.getElementById("email-warning-banner");
  if (data.risk_score >= 70) {
    wb.className = "warning-banner";
    wb.textContent = "WARNING: High phishing risk! Do not click links, reply, or open attachments.";
    wb.classList.remove("hidden");
  } else if (data.risk_score >= 40) {
    wb.className = "warning-banner amber";
    wb.textContent = "CAUTION: Multiple phishing or impersonation signs detected.";
    wb.classList.remove("hidden");
  } else wb.classList.add("hidden");

  fillReasonList(document.getElementById("email-indicators-list"), data.indicators, "No phishing indicators found.");

  const ls = document.getElementById("email-links-section");
  const ll = document.getElementById("email-links-list"); ll.replaceChildren();
  if (data.links && data.links.length) {
    for (const lf of data.links) {
      const li = document.createElement("li"); li.className = "reason-row";
      const wrap = document.createElement("div"); wrap.className = "link-row";
      const txt = document.createElement("div");
      const code = document.createElement("code"); code.textContent = lf.url;
      const meta = document.createElement("div"); meta.className = "muted";
      meta.textContent = `${lf.registered_domain} • ${lf.risk_score}/100`;
      txt.append(code, meta);
      const b = document.createElement("button"); b.type = "button"; b.className = "mini-btn"; b.textContent = "Inspect URL";
      b.addEventListener("click", () => { document.getElementById("url-input").value = lf.url; switchTab("scanner"); runScan(lf.url); });
      wrap.append(txt, b); li.appendChild(wrap); ll.appendChild(li);
    }
    ls.classList.remove("hidden");
  } else ls.classList.add("hidden");

  const as = document.getElementById("email-attachments-section");
  const al = document.getElementById("email-attachments-list"); al.replaceChildren();
  if (data.attachments && data.attachments.length) {
    for (const af of data.attachments) {
      const li = document.createElement("li"); li.className = "reason-row";
      const st = document.createElement("span"); st.textContent = `${af.filename} — ${af.reason}`;
      const pill = document.createElement("span"); pill.className = "pts-pill"; pill.textContent = af.severity.toUpperCase();
      li.append(st, pill); al.appendChild(li);
    }
    as.classList.remove("hidden");
  } else as.classList.add("hidden");

  document.getElementById("email-action").textContent = data.recommended_action;
  document.getElementById("email-status").textContent = data.verdict_status.replaceAll("_", " ");
  document.getElementById("email-link-count").textContent = String((data.links || []).length);
  document.getElementById("email-note").textContent = data.note || "";
  const rLink = document.getElementById("email-official-report-link");
  if (data.official_report_channel && isSafeHttp(data.official_report_channel)) {
    rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
  } else rLink.classList.add("hidden");

  document.getElementById("email-result").classList.remove("hidden");
}

for (const c of document.querySelectorAll(".email-chip")) {
  c.addEventListener("click", () => {
    const sc = EMAIL_SCENARIOS[c.getAttribute("data-scenario")];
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
});
document.getElementById("email-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const errEl = document.getElementById("email-error"); clearAlert(errEl);
  const atts = document.getElementById("email-attachments").value.split(",").map((s) => s.trim()).filter(Boolean);
  const res = await fetch(`${API_BASE}/scan/email`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      from_header: document.getElementById("email-from").value.trim(),
      reply_to: document.getElementById("email-reply-to").value.trim(),
      subject: document.getElementById("email-subject").value.trim(),
      body: document.getElementById("email-body").value,
      attachment_names: atts,
    }),
  });
  const data = await res.json();
  if (!res.ok) return setAlert(errEl, "error", data.detail || "Could not scan email.");
  renderEmailResult(data);
});
document.getElementById("eml-file-input").addEventListener("change", async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  const errEl = document.getElementById("email-error"); clearAlert(errEl);
  const res = await fetch(`${API_BASE}/scan/email/eml`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ raw_eml: await file.text() }),
  });
  const data = await res.json();
  if (!res.ok) return setAlert(errEl, "error", data.detail || "Could not parse .eml.");
  renderEmailResult(data);
});
function fileToDataUrl(file) {
  return new Promise((resolve, reject) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result || ""));
    r.onerror = () => reject(new Error("Read error"));
    r.readAsDataURL(file);
  });
}
document.getElementById("email-photo-input").addEventListener("change", async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  const errEl = document.getElementById("email-error");
  const priv = document.getElementById("email-privacy-banner");
  clearAlert(errEl); clearAlert(priv);
  if (file.size > 20 * 1024 * 1024) return setAlert(errEl, "error", "Maximum image size is 20 MB.");
  const res = await fetch(`${API_BASE}/scan/email/image`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ image_base64: await fileToDataUrl(file), filename: file.name }),
  });
  const data = await res.json();
  if (!res.ok) return setAlert(errEl, "error", data.detail || "Could not read photo.");
  document.getElementById("ocr-extracted-text").textContent = data.extracted_text;
  document.getElementById("ocr-preview-box").classList.remove("hidden");
  if (data.privacy_warning) setAlert(priv, "info", data.privacy_warning);
  renderEmailResult(data.email_scan);
});

/* Social Check */
function renderSocialResult(data) {
  const tier = tierForScore(data.risk_score, data.verdict_status);
  document.getElementById("social-banner").className = `result-banner tier-${tier.key}`;
  const iconBox = document.getElementById("social-icon-box");
  iconBox.className = `tier-icon-box tier-${tier.key}-text`;
  iconBox.textContent = tier.icon;
  const eye = document.getElementById("social-eyebrow");
  eye.className = `tier-eyebrow tier-${tier.key}-text`;
  eye.textContent = tier.label;
  document.getElementById("social-headline").textContent = tier.headline;
  document.getElementById("social-username-title").textContent = `@${data.username}`;
  updateRing("social-ring-progress", "social-risk-score", data.risk_score, tier.colorVar);
  fillReasonList(document.getElementById("social-indicators-list"), data.indicators, "No impersonation indicators found.");
  document.getElementById("social-action").textContent = data.recommended_action;
  document.getElementById("social-status").textContent = data.verdict_status.replaceAll("_", " ");
  document.getElementById("social-note").textContent = data.note || "";
  const rLink = document.getElementById("social-official-report-link");
  if (data.official_report_channel && isSafeHttp(data.official_report_channel) && data.risk_score >= 28) {
    rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
  } else rLink.classList.add("hidden");
  document.getElementById("social-result").classList.remove("hidden");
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
document.getElementById("social-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = document.getElementById("social-error"); clearAlert(err);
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
  const data = await res.json();
  if (!res.ok) return setAlert(err, "error", data.detail || "Could not check profile.");
  renderSocialResult(data);
});

/* Report */
document.getElementById("report-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fb = document.getElementById("report-feedback"); clearAlert(fb);
  const res = await fetch(`${API_BASE}/reports`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      url: document.getElementById("report-url").value.trim(),
      category: document.getElementById("report-category").value,
      evidence_note: document.getElementById("report-note").value.trim() || null,
      client_reporter_id: getOrCreateReporterId(),
    }),
  });
  const data = await res.json();
  if (!res.ok) return setAlert(fb, "error", data.detail || "Report rejected.");
  setAlert(fb, data.duplicate ? "info" : "success", `${data.message} (#${data.report_id}, ${data.report_status})`);
});

/* Quiz */
function renderQuiz() {
  const q = QUIZ[qIdx];
  qAnswered = false;
  clearAlert(document.getElementById("quiz-feedback"));
  document.getElementById("quiz-next-btn").classList.add("hidden");
  document.getElementById("quiz-restart-btn").classList.add("hidden");
  document.getElementById("quiz-step-label").textContent = `Question ${qIdx + 1} of ${QUIZ.length} • Score: ${qScore}/${QUIZ.length}`;
  document.getElementById("quiz-progress-fill").style.width = `${((qIdx + 1) / QUIZ.length) * 100}%`;
  document.getElementById("quiz-prompt").textContent = q.prompt;
  const opts = document.getElementById("quiz-options"); opts.replaceChildren();
  for (const o of q.options) {
    const b = document.createElement("button"); b.type = "button"; b.className = "quiz-option"; b.textContent = o.label;
    b.addEventListener("click", () => {
      if (qAnswered) return; qAnswered = true;
      for (const all of opts.querySelectorAll("button")) all.disabled = true;
      const fb = document.getElementById("quiz-feedback");
      if (o.correct) { b.classList.add("correct"); qScore += 1; setAlert(fb, "success", `Nice catch! ${q.explanation}`); }
      else { b.classList.add("wrong"); setAlert(fb, "error", `Good try! ${q.explanation}`); }
      document.getElementById("quiz-step-label").textContent = `Question ${qIdx + 1} of ${QUIZ.length} • Score: ${qScore}/${QUIZ.length}`;
      if (qIdx < QUIZ.length - 1) document.getElementById("quiz-next-btn").classList.remove("hidden");
      else document.getElementById("quiz-restart-btn").classList.remove("hidden");
    });
    opts.appendChild(b);
  }
}
document.getElementById("quiz-next-btn").addEventListener("click", () => { qIdx += 1; renderQuiz(); });
document.getElementById("quiz-restart-btn").addEventListener("click", () => { qIdx = 0; qScore = 0; renderQuiz(); });

/* Admin Moderation Dashboard */
function adminHeaders() {
  return { "Content-Type": "application/json", Authorization: `Bearer ${adminBearerToken}` };
}
async function loadAdmin() {
  if (!adminBearerToken) return;
  const [sr, rr, lr] = await Promise.all([
    fetch(`${API_BASE}/admin/stats`, { headers: adminHeaders() }),
    fetch(`${API_BASE}/admin/reports?limit=30`, { headers: adminHeaders() }),
    fetch(`${API_BASE}/admin/audit-logs?limit=20`, { headers: adminHeaders() }),
  ]);
  if (sr.status === 401) {
    adminBearerToken = null;
    document.getElementById("admin-workspace").classList.add("hidden");
    document.getElementById("admin-login-form").classList.remove("hidden");
    return;
  }
  const stats = await sr.json();
  const reports = await rr.json();
  const logs = await lr.json();

  const sg = document.getElementById("admin-stats-grid"); sg.replaceChildren();
  const totalScans = Object.values(stats.scans_by_verdict || {}).reduce((a, b) => a + b, 0);
  for (const [k, v] of [
    ["Verified brands", stats.trusted_domains_count],
    ["Pending reports", (stats.reports_by_status || {}).pending || 0],
    ["Accepted reports", (stats.reports_by_status || {}).accepted || 0],
    ["Confirmed threats", (stats.domains_by_status || {}).confirmed || 0],
    ["Total scans", totalScans],
  ]) {
    const t = document.createElement("div"); t.className = "stat-tile";
    const s = document.createElement("span"); s.textContent = k;
    const st = document.createElement("strong"); st.textContent = String(v);
    t.append(s, st); sg.appendChild(t);
  }

  const rb = document.getElementById("admin-reports-tbody"); rb.replaceChildren();
  if (!(reports.items || []).length) {
    const tr = document.createElement("tr"); const td = document.createElement("td"); td.colSpan = 5; td.className = "muted";
    td.textContent = "No reports yet."; tr.appendChild(td); rb.appendChild(tr);
  } else {
    for (const r of reports.items) {
      const tr = document.createElement("tr");
      const c1 = document.createElement("td"); c1.textContent = `#${r.id}`;
      const c2 = document.createElement("td"); c2.className = "mono"; c2.textContent = r.registered_domain;
      const c3 = document.createElement("td"); c3.textContent = r.category;
      const c4 = document.createElement("td"); c4.textContent = r.status;
      const c5 = document.createElement("td"); const wrap = document.createElement("div"); wrap.className = "mod-btns";
      for (const act of ["accepted", "rejected"]) {
        const b = document.createElement("button"); b.type = "button"; b.className = "mini-btn";
        b.textContent = act === "accepted" ? "Accept" : "Reject";
        b.addEventListener("click", async () => {
          await fetch(`${API_BASE}/admin/reports/${r.id}`, {
            method: "PATCH", headers: adminHeaders(),
            body: JSON.stringify({ status: act, moderator_note: `Set ${act} via dashboard` }),
          });
          loadAdmin();
        });
        wrap.appendChild(b);
      }
      c5.appendChild(wrap); tr.append(c1, c2, c3, c4, c5); rb.appendChild(tr);
    }
  }

  const al = document.getElementById("admin-audit-list"); al.replaceChildren();
  for (const log of logs.items || []) {
    const li = document.createElement("li"); li.className = "reason-row";
    const span = document.createElement("span"); span.textContent = `${log.action} on ${log.target_type} #${log.target_id}`;
    const dt = document.createElement("span"); dt.className = "pts-pill"; dt.textContent = log.created_at.slice(0, 19);
    li.append(span, dt); al.appendChild(li);
  }
}

document.getElementById("admin-login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const err = document.getElementById("admin-error"); clearAlert(err);
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      username: document.getElementById("admin-username").value.trim(),
      password: document.getElementById("admin-password").value,
    }),
  });
  const data = await res.json();
  if (!res.ok) return setAlert(err, "error", data.detail || "Login failed.");
  adminBearerToken = data.access_token;
  document.getElementById("admin-password").value = "";
  document.getElementById("admin-login-form").classList.add("hidden");
  document.getElementById("admin-workspace").classList.remove("hidden");
  document.getElementById("admin-user-label").textContent = `Signed in as ${data.username} (${data.role})`;
  loadAdmin();
});
document.getElementById("admin-refresh-btn").addEventListener("click", loadAdmin);
document.getElementById("admin-logout-btn").addEventListener("click", () => {
  adminBearerToken = null;
  document.getElementById("admin-workspace").classList.add("hidden");
  document.getElementById("admin-login-form").classList.remove("hidden");
});
document.getElementById("admin-override-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fb = document.getElementById("admin-override-feedback"); clearAlert(fb);
  const d = document.getElementById("override-domain").value.trim();
  const res = await fetch(`${API_BASE}/admin/domains/${encodeURIComponent(d)}/verdict`, {
    method: "PUT", headers: adminHeaders(),
    body: JSON.stringify({
      status: document.getElementById("override-status").value,
      risk_score: Number(document.getElementById("override-score").value || 0),
    }),
  });
  const data = await res.json();
  if (!res.ok) return setAlert(fb, "error", data.detail || "Failed.");
  setAlert(fb, "success", `Updated ${data.registered_domain} → ${data.status} (${data.risk_score}/100).`);
  loadAdmin();
});

checkHealth();
loadTrustedDomains();
renderQuiz();
if (window.location.hash === "#email") switchTab("email");
else if (window.location.hash === "#social") switchTab("social");
else if (window.location.hash === "#admin") switchTab("admin");
