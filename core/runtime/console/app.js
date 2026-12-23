"use strict";

const element = (id) => document.getElementById(id);
const controls = element("controls");
const status = element("status");
const result = element("result");
const identifiers = /^[A-Za-z0-9_.-]{1,128}$/;

function output(message, value) {
  status.textContent = message;
  result.hidden = value === undefined;
  result.textContent = value === undefined ? "" : JSON.stringify(value, null, 2);
}

let session = 0;

function clearSession() {
  session++;
  controls.disabled = !window.isSecureContext;
  for (const id of ["key", "feature", "record", "idem", "version"]) element(id).value = "";
  element("payload").value = "{}";
  output("Session cleared.");
}

function identifier(id, label) {
  const value = element(id).value.trim();
  if (!identifiers.test(value) || value === "." || value === "..") {
    throw new Error(`Enter a valid ${label} (up to 128 letters, digits, dots, underscores or dashes).`);
  }
  return encodeURIComponent(value);
}

function expectedVersion() {
  const raw = element("version").value.trim();
  if (!/^[1-9][0-9]*$/.test(raw) || !Number.isSafeInteger(Number(raw))) {
    throw new Error("Load or enter the current version first.");
  }
  return Number(raw);
}

async function readSuccess(action, response, id) {
  if (action === "delete") {
    if (response.status !== 204) throw new Error("Unexpected delete response");
    return;
  }
  if (response.status !== 200 && !(action === "create" && response.status === 201)) {
    throw new Error("Unexpected response status");
  }
  const data = await response.json();
  if (action === "usage") {
    if (!Number.isSafeInteger(data?.units) || data.units < 0) throw new Error("Invalid usage");
  } else {
    if (data?.id !== id || !Number.isSafeInteger(data.version) || data.version < 1 ||
        typeof data.payload_json !== "string") throw new Error("Invalid record");
    JSON.parse(data.payload_json);
  }
  return data;
}

async function act(action) {
  const currentSession = session;
  const key = element("key").value.trim();
  if (!key || !/^[!-~]{1,4096}$/.test(key)) {
    output("Enter a valid tenant API key.");
    return;
  }

  let url = "/api/v1/usage";
  const method = { get: "GET", create: "POST", update: "PUT", delete: "DELETE", usage: "GET" }[action];
  const headers = { "X-API-Key": key, Accept: "application/json" };
  let body;
  try {
    if (action !== "usage") {
      const id = identifier("record", "record ID");
      const feature = identifier("feature", "feature");
      url = `/api/v1/features/${feature}/state`;
      if (action !== "create") url += `/${id}`;
      if (action === "delete") url += `?version=${expectedVersion()}`;
      if (action === "create" || action === "update") {
        let payload;
        try { payload = JSON.parse(element("payload").value); }
        catch { throw new Error("Payload must be valid JSON."); }
        headers["Content-Type"] = "application/json";
        if (action === "create") {
          identifier("idem", "idempotency key");
          headers["Idempotency-Key"] = element("idem").value.trim();
          body = JSON.stringify({ id, payload });
        } else {
          body = JSON.stringify({ version: expectedVersion(), payload });
        }
      }
    }
  } catch (error) {
    output(error.message);
    return;
  }
  if (action === "delete" && !window.confirm("Delete this record? Used quota is not refunded.")) return;

  controls.disabled = true;
  output("Request in progress…");
  try {
    const response = await fetch(url, {
      method, headers, body, cache: "no-store", mode: "same-origin", credentials: "omit",
      redirect: "error", signal: AbortSignal.timeout(15000),
    });
    if (session !== currentSession) return;
    if (!response.ok) {
      const messages = {
        400: "The request was invalid.",
        401: "Authentication failed. Check your API key.",
        403: "This key does not have permission for that action.",
        404: "No matching record or enabled feature.",
        409: "Conflict. Reload the record or check the idempotency key.",
        422: "The request body was invalid.",
        429: "The tenant quota is missing or exhausted.",
        503: "The service is temporarily unavailable.",
      };
      output(messages[response.status] || `Request failed (HTTP ${response.status}).`);
      return;
    }
    let data;
    try {
      data = await readSuccess(action, response, element("record").value.trim());
    } catch {
      if (session === currentSession) output("Unexpected server response. Reload before retrying.");
      return;
    }
    if (session !== currentSession) return;
    if (action !== "usage" && action !== "delete") {
      element("version").value = data.version;
      element("payload").value = data.payload_json;
    }
    if (action === "delete") {
      element("version").value = "";
      element("payload").value = "{}";
    }
    const message = action === "create" && response.status === 200
      ? "Existing record returned. No extra usage was charged."
      : { get: "Record loaded.", create: "Record created.", update: "Record updated.",
          delete: "Record deleted.", usage: "Tenant usage loaded." }[action];
    output(message, data);
  } catch {
    if (session === currentSession) output("The request did not finish. Reload before retrying. Keep the same idempotency key when retrying a create.");
  } finally {
    if (session === currentSession) controls.disabled = false;
  }
}

element("console").addEventListener("submit", (event) => event.preventDefault());
if (!window.isSecureContext) {
  output("Use HTTPS or a trusted loopback address before entering credentials.");
} else {
  controls.disabled = false;
  output("No record loaded.");
  for (const button of document.querySelectorAll("[data-action]")) {
    button.addEventListener("click", () => void act(button.dataset.action));
  }
  for (const id of ["key", "feature", "record"]) {
    element(id).addEventListener("input", () => {
      element("idem").value = "";
      element("version").value = "";
      element("payload").value = "{}";
      output("No record loaded.");
    });
  }
  element("clear").addEventListener("click", clearSession);
  window.addEventListener("pagehide", clearSession);
}
