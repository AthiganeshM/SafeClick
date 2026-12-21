/* SafeClick GitHub Pages UI controller — circular SVG ring gauge + 5-tier scale.
 * Pure client-side ES module, strictly XSS-safe (textContent/DOM nodes only).
 */

import { evaluateUrlOffline } from "./lib/domain_utils.js";
import {
  evaluateEmailOffline,
  evaluateSocialProfileOffline,
  parseRawEmlClient,
} from "./lib/email_social.js";

const THEME_KEY = "safeclick_theme";
const RING_CIRC = 2 * Math.PI * 42; // 263.89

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

let trustedBrands = [];
let lastCleanUrl = "";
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

function fillReasonList(listEl, indicators, emptyMsg) {
  listEl.replaceChildren();
  if (!indicators || !indicators.length) {
    const li = document.createElement("li");
    li.className = "reason-row";
    const span = document.createElement("span");
    span.textContent = emptyMsg;
    li.appendChild(span);
    listEl.appendChild(li);
    return;
  }
  for (const ind of indicators) {
    const li = document.createElement("li");
    li.className = "reason-row";
    const msg = document.createElement("span");
    msg.textContent = ind.message;
    const pts = document.createElement("span");
    pts.className = "pts-pill";
    pts.textContent = ind.points > 0 ? `+${ind.points}` : "INFO";
    li.append(msg, pts);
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

function runUrlScan(rawInput) {
  const url = normalizeUserUrlInput(rawInput);
  const err = document.getElementById("scan-error");
  const panel = document.getElementById("scan-result");
  err.classList.add("hidden");
  try {
    const data = evaluateUrlOffline(url, trustedBrands);
    lastCleanUrl = data.normalized_url;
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

    fillReasonList(
      document.getElementById("indicators-list"),
      data.indicators,
      "No warning signs were found in this web address."
    );
    document.getElementById("what-to-do").textContent = data.matched_brand && !data.is_official
      ? `What to do: Be careful. If you wanted ${data.matched_brand.company_name}, open ${data.matched_brand.official_domain} directly instead.`
      : `What to do: ${data.explanation}`;

    renderAnatomy(url, data);
    document.getElementById("meta-owner").textContent = data.registered_domain;
    document.getElementById("meta-brand").textContent = data.matched_brand ? data.matched_brand.company_name : "None";
    document.getElementById("meta-status").textContent = data.verdict_status.replaceAll("_", " ");
    document.getElementById("honesty-note").textContent = data.note || "";

    const rLink = document.getElementById("official-report-link");
    if (data.official_report_channel && isSafeHttp(data.official_report_channel) && !data.is_official) {
      rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
    } else rLink.classList.add("hidden");

    panel.classList.remove("hidden");
    panel.scrollIntoView({ behavior: "smooth", block: "nearest" });
  } catch (e) {
    panel.classList.add("hidden");
    err.textContent = e instanceof Error ? e.message : "Enter a valid http:// or https:// address.";
    err.classList.remove("hidden");
  }
}

document.getElementById("scan-form").addEventListener("submit", (e) => {
  e.preventDefault();
  runUrlScan(document.getElementById("url-input").value);
});
for (const c of document.querySelectorAll(".url-chip[data-url]")) {
  c.addEventListener("click", () => {
    const u = c.getAttribute("data-url");
    document.getElementById("url-input").value = u;
    runUrlScan(u);
  });
}
document.getElementById("copy-url-btn").addEventListener("click", async () => {
  const btn = document.getElementById("copy-url-btn");
  if (!lastCleanUrl) return;
  try {
    await navigator.clipboard.writeText(lastCleanUrl);
    btn.textContent = "Copied!";
    setTimeout(() => { btn.textContent = "Copy clean URL"; }, 1400);
  } catch {}
});

/* Email Scanner */
function renderEmailResult(data) {
  const priv = document.getElementById("email-privacy-banner");
  if (data.redacted_count > 0) {
    priv.textContent = `Privacy protection: SafeClick redacted ${data.redacted_count} possible password/OTP value(s).`;
    priv.classList.remove("hidden");
  } else priv.classList.add("hidden");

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
  if (data.links.length) {
    for (const lf of data.links) {
      const li = document.createElement("li"); li.className = "reason-row";
      const wrap = document.createElement("div"); wrap.className = "link-row";
      const txt = document.createElement("div");
      const code = document.createElement("code"); code.textContent = lf.url;
      const meta = document.createElement("div"); meta.className = "muted";
      meta.textContent = `${lf.registered_domain} • ${lf.risk_score}/100`;
      txt.append(code, meta);
      const b = document.createElement("button"); b.type = "button"; b.className = "mini-btn"; b.textContent = "Inspect URL";
      b.addEventListener("click", () => { document.getElementById("url-input").value = lf.url; switchTab("scanner"); runUrlScan(lf.url); });
      wrap.append(txt, b); li.appendChild(wrap); ll.appendChild(li);
    }
    ls.classList.remove("hidden");
  } else ls.classList.add("hidden");

  const as = document.getElementById("email-attachments-section");
  const al = document.getElementById("email-attachments-list"); al.replaceChildren();
  if (data.attachments.length) {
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
  document.getElementById("email-link-count").textContent = String(data.links.length);
  document.getElementById("email-redacted-count").textContent = String(data.redacted_count);
  document.getElementById("email-note").textContent = data.note || "";

  const rLink = document.getElementById("email-official-report-link");
  if (data.official_report_channel && isSafeHttp(data.official_report_channel)) {
    rLink.href = data.official_report_channel; rLink.classList.remove("hidden");
  } else rLink.classList.add("hidden");

  document.getElementById("email-result").classList.remove("hidden");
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
  renderEmailResult(evaluateEmailOffline({
    from_header: document.getElementById("email-from").value.trim(),
    reply_to: document.getElementById("email-reply-to").value.trim(),
    subject: document.getElementById("email-subject").value.trim(),
    body: document.getElementById("email-body").value,
    attachment_names: atts,
  }, trustedBrands));
});
document.getElementById("email-clear-btn").addEventListener("click", () => {
  document.getElementById("email-form").reset();
  document.getElementById("email-result").classList.add("hidden");
  document.getElementById("email-privacy-banner").classList.add("hidden");
});
document.getElementById("eml-file-input").addEventListener("change", async (e) => {
  const file = e.target.files && e.target.files[0];
  if (!file) return;
  const parsed = parseRawEmlClient(await file.text());
  document.getElementById("email-from").value = parsed.from_header;
  document.getElementById("email-reply-to").value = parsed.reply_to;
  document.getElementById("email-subject").value = parsed.subject;
  document.getElementById("email-body").value = parsed.body;
  document.getElementById("email-attachments").value = parsed.attachment_names.join(", ");
  renderEmailResult(evaluateEmailOffline(parsed, trustedBrands));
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
document.getElementById("social-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const err = document.getElementById("social-error"); err.classList.add("hidden");
  try {
    renderSocialResult(evaluateSocialProfileOffline({
      username_or_url: document.getElementById("social-handle").value.trim(),
      compare_to_official_handle: document.getElementById("social-compare").value.trim(),
      display_name: document.getElementById("social-display").value.trim(),
      bio: document.getElementById("social-bio").value.trim(),
      external_url: document.getElementById("social-link").value.trim(),
    }, trustedBrands));
  } catch (ex) {
    err.textContent = ex instanceof Error ? ex.message : "Enter a valid username.";
    err.classList.remove("hidden");
  }
});

/* Quiz */
function renderQuiz() {
  const q = QUIZ[qIdx];
  qAnswered = false;
  const fb = document.getElementById("quiz-feedback"); fb.classList.add("hidden");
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
      if (o.correct) { b.classList.add("correct"); qScore += 1; fb.className = "alert success"; fb.textContent = `Nice catch! ${q.explanation}`; }
      else { b.classList.add("wrong"); fb.className = "alert error"; fb.textContent = `Good try! ${q.explanation}`; }
      document.getElementById("quiz-step-label").textContent = `Question ${qIdx + 1} of ${QUIZ.length} • Score: ${qScore}/${QUIZ.length}`;
      if (qIdx < QUIZ.length - 1) document.getElementById("quiz-next-btn").classList.remove("hidden");
      else document.getElementById("quiz-restart-btn").classList.remove("hidden");
    });
    opts.appendChild(b);
  }
}
document.getElementById("quiz-next-btn").addEventListener("click", () => { qIdx += 1; renderQuiz(); });
document.getElementById("quiz-restart-btn").addEventListener("click", () => { qIdx = 0; qScore = 0; renderQuiz(); });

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
      const a = document.createElement("a"); a.href = b.official_report_url; a.target = "_blank"; a.rel = "noopener noreferrer"; a.textContent = "Official link ↗"; td3.appendChild(a);
    } else { const s = document.createElement("span"); s.className = "muted"; s.textContent = "None verified"; td3.appendChild(s); }
    const td4 = document.createElement("td");
    const btn = document.createElement("button"); btn.type = "button"; btn.className = "mini-btn"; btn.textContent = "Scan";
    btn.addEventListener("click", () => { const u = `https://${b.registered_domain}`; document.getElementById("url-input").value = u; switchTab("scanner"); runUrlScan(u); });
    td4.appendChild(btn); tr.append(td1, td2, td3, td4); tb.appendChild(tr);
  }
  renderQuiz();
  if (window.location.hash === "#email") switchTab("email");
  else if (window.location.hash === "#social") switchTab("social");
}
init();
