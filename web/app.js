const API_BASE = window.ISITDOWN_API || "/api/v1";

const form = document.getElementById("check-form");
const input = document.getElementById("url");
const button = document.getElementById("check-button");
const statusLine = document.getElementById("status");
const panel = document.getElementById("result-panel");
const resultUrl = document.getElementById("result-url");
const resultStatus = document.getElementById("result-status");
const resultMeta = document.getElementById("result-meta");
const resultGrid = document.getElementById("result-grid");
const againButton = document.getElementById("again-button");
const copyButton = document.getElementById("copy-button");

let lastResult = null;

function setStatus(message, isError = false) {
  statusLine.textContent = message;
  statusLine.classList.toggle("error", isError);
}

function normalizeUrl(raw) {
  const value = raw.trim();
  if (!value) throw new Error("Enter a website URL.");

  const candidate = /^https?:\/\//i.test(value) ? value : `https://${value}`;
  let url;
  try {
    url = new URL(candidate);
  } catch {
    throw new Error("That URL is not valid.");
  }

  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new Error("Only http and https are supported.");
  }
  if (url.username || url.password) {
    throw new Error("URLs with user credentials are not supported.");
  }
  if (url.port && url.port !== "80" && url.port !== "443") {
    throw new Error("Only ports 80 and 443 are supported.");
  }
  return url.href;
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function addCard(title, value, note) {
  const card = el("div", "card");
  card.appendChild(el("h3", "", title));
  card.appendChild(el("p", "value", value));
  if (note) card.appendChild(el("p", "", note));
  resultGrid.appendChild(card);
}

function formatTime(iso) {
  if (!iso) return "unknown";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function renderResult(data) {
  lastResult = data;
  resultGrid.replaceChildren();

  const status = (data.status || "UNKNOWN").toUpperCase();
  const allowed = ["HEALTHY", "DEGRADED", "DOWN", "UNKNOWN"];
  const safeStatus = allowed.includes(status) ? status : "UNKNOWN";

  resultUrl.textContent = data.url || input.value;
  resultStatus.textContent = safeStatus;
  resultStatus.className = `badge ${safeStatus.toLowerCase()}`;

  const duration = typeof data.duration_ms === "number" ? `${data.duration_ms} ms` : "not measured";
  resultMeta.textContent = `Checked at ${formatTime(data.checked_at)} · Total ${duration}`;

  const checks = data.checks || {};

  const http = checks.http || {};
  addCard("HTTP", http.status_code ? String(http.status_code) : (http.status || "not available"), http.note || "");

  const dns = checks.dns || {};
  const records = dns.records || {};
  const a = (records.A || []).join(", ") || "none";
  const aaaa = (records.AAAA || []).join(", ") || "none";
  addCard("DNS", dns.status || "not available", `A: ${a} · AAAA: ${aaaa}`);

  const ssl = checks.ssl || {};
  const sslValue = typeof ssl.days_remaining === "number" ? `${ssl.days_remaining} days left` : (ssl.status || "not available");
  addCard("SSL", sslValue, ssl.expires_at ? `Expires ${formatTime(ssl.expires_at)}` : "");

  const redirect = checks.redirect || {};
  const count = typeof redirect.count === "number" ? `${redirect.count} hop(s)` : (redirect.status || "not available");
  addCard("Redirect", count, redirect.final_url || "");

  const httpTime = typeof http.response_time_ms === "number" ? `${http.response_time_ms} ms` : "not measured";
  addCard("Response time", httpTime, "Reference value from this server.");

  panel.hidden = false;
  panel.scrollIntoView({ behavior: "smooth", block: "start" });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  setStatus("");

  let url;
  try {
    url = normalizeUrl(input.value);
  } catch (error) {
    setStatus(error.message, true);
    return;
  }

  button.disabled = true;
  setStatus("Checking…");

  try {
    const response = await fetch(`${API_BASE}/check`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });
    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      const message = data.error && data.error.message ? data.error.message : "The check could not be completed.";
      throw new Error(message);
    }

    setStatus("Done.");
    renderResult(data);
  } catch (error) {
    setStatus(error.message || "The check failed. Please try again.", true);
  } finally {
    button.disabled = false;
  }
});

againButton.addEventListener("click", () => {
  panel.hidden = true;
  input.focus();
  window.scrollTo({ top: 0, behavior: "smooth" });
});

copyButton.addEventListener("click", async () => {
  if (!lastResult) return;
  try {
    await navigator.clipboard.writeText(JSON.stringify(lastResult, null, 2));
    setStatus("Result copied.");
  } catch {
    setStatus("Copy failed. Select the result manually.", true);
  }
});
