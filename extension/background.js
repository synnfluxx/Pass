const api = globalThis.browser ?? chrome;
const HOST_NAME = "dev.mxwq.pass";
const NATIVE_TIMEOUT_MS = 30000;

const POPUP_ACTIONS = new Set([
  "status",
  "unlock",
  "unlock_touch_id",
  "lock",
  "list",
  "get",
  "copy_secret",
  "generate",
  "passkey_list",
  "passkey_delete",
]);

let port = null;
let nextId = 1;
const pending = new Map();

function isSafariRuntime() {
  try {
    return api.runtime.getURL("").startsWith("safari-web-extension://");
  } catch {
    return false;
  }
}

// Register MAIN world WebAuthn interceptor programmatically for both Safari and Chrome.
async function ensureMainWorldScript() {
  if (!api.scripting?.registerContentScripts) return;
  const spec = {
    id: "pass-webauthn-main",
    matches: ["https://*/*", "http://localhost/*"],
    js: ["passkey-inject.js"],
    runAt: "document_start",
    world: "MAIN",
    persistAcrossSessions: true,
  };
  try {
    const existing = await api.scripting.getRegisteredContentScripts({ ids: [spec.id] });
    if (existing && existing.length > 0) {
      await api.scripting.updateContentScripts([spec]);
    } else {
      await api.scripting.registerContentScripts([spec]);
    }
  } catch {
    try {
      await api.scripting.registerContentScripts([spec]);
    } catch {}
  }
}

if (api.runtime?.onInstalled) {
  api.runtime.onInstalled.addListener(() => {
    ensureMainWorldScript();
  });
}
if (api.runtime?.onStartup) {
  api.runtime.onStartup.addListener(() => {
    ensureMainWorldScript();
  });
}
ensureMainWorldScript();

function ensurePort() {
  if (port) return port;
  port = api.runtime.connectNative(HOST_NAME);

  port.onMessage.addListener((msg) => {
    const id = msg?.id;
    if (id != null && pending.has(id)) {
      const entry = pending.get(id);
      pending.delete(id);
      clearTimeout(entry.timer);
      entry.resolve(msg);
    }
  });

  port.onDisconnect.addListener(() => {
    const err = api.runtime.lastError?.message || "Native host disconnected";
    port = null;
    for (const entry of pending.values()) {
      clearTimeout(entry.timer);
      entry.resolve({ ok: false, error: err });
    }
    pending.clear();
  });

  return port;
}

async function sendNative(payload) {
  if (isSafariRuntime()) {
    try {
      const res = await api.runtime.sendNativeMessage(HOST_NAME, payload);
      return res ?? { ok: false, error: "Empty response from Safari native handler" };
    } catch (e) {
      return { ok: false, error: String(e) };
    }
  }

  return new Promise((resolve) => {
    let id = null;
    let timer = null;
    try {
      const p = ensurePort();
      id = nextId++;
      timer = setTimeout(() => {
        if (pending.has(id)) {
          pending.delete(id);
          resolve({ ok: false, error: "Native host request timed out" });
        }
      }, NATIVE_TIMEOUT_MS);
      pending.set(id, { resolve, timer });
      p.postMessage({ ...payload, id });
    } catch (e) {
      if (timer) clearTimeout(timer);
      if (id != null) pending.delete(id);
      port = null;
      resolve({ ok: false, error: String(e) });
    }
  });
}

function b64urlEncodeUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function isIpLiteral(host) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return true;
  if (host.includes(":") || host.startsWith("[")) return true;
  return false;
}

function isValidDnsHost(host) {
  if (!host || host.length > 253) return false;
  if (isIpLiteral(host)) return false;
  if (host.startsWith(".") || host.endsWith(".")) return false;
  const labels = host.split(".");
  for (const label of labels) {
    if (!label || label.length > 63) return false;
    if (label.startsWith("-") || label.endsWith("-")) return false;
    if (!/^[a-z0-9-]+$/.test(label)) return false;
  }
  return true;
}

function canonicalizeRpId(rawRp) {
  if (typeof rawRp !== "string") return null;
  const trimmed = rawRp.trim();
  if (!trimmed || trimmed.length > 253) return null;
  if (/[/?#@\\:\s]/.test(trimmed)) return null;
  try {
    // Converts Unicode IDN labels to ASCII Punycode matching URL.hostname.
    // Full Mozilla PSL validation (e.g. blogspot.com, myshopify.com) is enforced in Rust core.
    const parsed = new URL(`https://${trimmed}`);
    if (parsed.port || parsed.pathname !== "/" || parsed.search || parsed.hash) return null;
    const host = parsed.hostname.toLowerCase();
    if (host === "localhost") return "localhost";
    if (!isValidDnsHost(host) || !host.includes(".")) return null;
    return host;
  } catch {
    return null;
  }
}

function parseTrustedOrigin(sender) {
  // Safari omits sender.origin on MessageSender; derive from sender.url and cross-check when present.
  if (sender.origin === "null") return null;
  try {
    const u = new URL(sender.url || "");
    if (!u.origin || u.origin === "null") return null;
    if (sender.origin && u.origin !== sender.origin) return null;
    const host = u.hostname.toLowerCase();
    if (u.protocol === "https:") {
      if (host !== "localhost" && !isValidDnsHost(host)) return null;
      return { origin: u.origin, hostname: host };
    }
    if (u.protocol === "http:" && host === "localhost") {
      return { origin: u.origin, hostname: "localhost" };
    }
    return null;
  } catch {
    return null;
  }
}

function isValidRpForHost(rpId, hostname) {
  if (!rpId || !hostname) return false;
  if (rpId === "localhost") return hostname === "localhost";
  return hostname === rpId || hostname.endsWith(`.${rpId}`);
}

function sanitizeStringList(list, maxItems = 64, maxLen = 256) {
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const item of list) {
    if (out.length >= maxItems) break;
    if (typeof item === "string" && item.length > 0 && item.length <= maxLen) {
      out.push(item);
    }
  }
  return out;
}

function isValidB64Url(str, maxLen = 256) {
  return typeof str === "string" && str.length > 0 && str.length <= maxLen && /^[A-Za-z0-9_-]+$/.test(str);
}

function sanitizeUV(raw) {
  return raw === "required" || raw === "preferred" || raw === "discouraged" ? raw : "preferred";
}

async function handleWebAuthn(payload, sender) {
  if (sender.frameId != null && sender.frameId !== 0) {
    return { ok: false, error: "Subframe WebAuthn not supported" };
  }
  const originInfo = parseTrustedOrigin(sender);
  if (!originInfo) {
    return { ok: false, error: "Untrusted origin" };
  }

  const action = typeof payload?.action === "string" ? payload.action : "";
  if (action === "status") {
    return sendNative({ action: "status" });
  }

  const rawRp = payload?.rp_id !== undefined && payload?.rp_id !== null ? payload.rp_id : originInfo.hostname;
  const rpId = canonicalizeRpId(rawRp);
  if (!rpId || !isValidRpForHost(rpId, originInfo.hostname)) {
    return { ok: false, error: "rpId does not match page origin" };
  }

  const uv = sanitizeUV(payload?.user_verification);

  if (action === "passkey_preflight_create") {
    const status = await sendNative({ action: "status" });
    if (!status?.ok || !status.data?.unlocked) {
      return { ok: true, data: { unlocked: false } };
    }
    const exclude = sanitizeStringList(payload?.exclude_credentials);
    if (exclude.length > 0) {
      const check = await sendNative({
        action: "passkey_find",
        rp_id: rpId,
        origin_host: originInfo.hostname,
        allow_credentials: exclude,
        user_verification: uv,
      });
      if (!check?.ok) {
        return check;
      }
      if ((check.data?.passkeys?.length || 0) > 0) {
        return { ok: false, error: "Credential already registered", error_code: "InvalidStateError" };
      }
    } else {
      const check = await sendNative({
        action: "passkey_validate_rp",
        rp_id: rpId,
        origin_host: originInfo.hostname,
        user_verification: uv,
      });
      if (!check?.ok) {
        return check;
      }
    }
    return { ok: true, data: { unlocked: true, rp_id: rpId } };
  }

  if (action === "passkey_find") {
    const res = await sendNative({
      action: "passkey_find",
      rp_id: rpId,
      origin_host: originInfo.hostname,
      allow_credentials: sanitizeStringList(payload?.allow_credentials),
      user_verification: uv,
    });
    if (res?.ok && res.data) {
      res.data.rp_id = rpId;
    }
    return res;
  }

  const challenge = payload?.challenge;
  if (!isValidB64Url(challenge, 256)) {
    return { ok: false, error: "Invalid challenge" };
  }

  if (action === "passkey_create") {
    const userId = payload?.user_id;
    if (!isValidB64Url(userId, 128)) {
      return { ok: false, error: "Invalid user_id" };
    }
    const rpName = typeof payload?.rp_name === "string" ? payload.rp_name.slice(0, 256) : rpId;
    const userName = typeof payload?.user_name === "string" ? payload.user_name.slice(0, 256) : "";
    const userDisplayName =
      typeof payload?.user_display_name === "string" ? payload.user_display_name.slice(0, 256) : userName;

    const clientDataObj = {
      type: "webauthn.create",
      challenge,
      origin: originInfo.origin,
      crossOrigin: false,
    };
    const clientDataB64 = b64urlEncodeUtf8(JSON.stringify(clientDataObj));
    const res = await sendNative({
      action: "passkey_create",
      rp_id: rpId,
      origin_host: originInfo.hostname,
      rp_name: rpName,
      user_id: userId,
      user_name: userName,
      user_display_name: userDisplayName,
      exclude_credentials: sanitizeStringList(payload?.exclude_credentials),
      user_verification: uv,
    });
    if (res?.ok && res.data) {
      res.data.client_data_json_b64url = clientDataB64;
    }
    return res;
  }

  if (action === "passkey_sign") {
    const credId = payload?.credential_id;
    if (!isValidB64Url(credId, 256)) {
      return { ok: false, error: "Invalid credential_id" };
    }
    const clientDataObj = {
      type: "webauthn.get",
      challenge,
      origin: originInfo.origin,
      crossOrigin: false,
    };
    const clientDataB64 = b64urlEncodeUtf8(JSON.stringify(clientDataObj));
    const res = await sendNative({
      action: "passkey_sign",
      credential_id: credId,
      rp_id: rpId,
      origin_host: originInfo.hostname,
      client_data_json: clientDataB64,
      user_verification: uv,
    });
    if (res?.ok && res.data) {
      res.data.client_data_json_b64url = clientDataB64;
    }
    return res;
  }

  return { ok: false, error: "Action not allowed for content script" };
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (sender.id !== api.runtime.id) {
    return false;
  }

  if (message?.type === "popup") {
    const popupUrl = api.runtime.getURL("popup.html");
    if (sender.tab || !sender.url || !sender.url.startsWith(popupUrl)) {
      sendResponse({ ok: false, error: "Forbidden" });
      return false;
    }
    const action = message.payload?.action;
    if (typeof action !== "string" || !POPUP_ACTIONS.has(action)) {
      sendResponse({ ok: false, error: "Unknown popup action" });
      return false;
    }
    if (action === "unlock_touch_id" && !isSafariRuntime()) {
      sendResponse({ ok: false, error: "Touch ID unlock is only supported in Safari" });
      return false;
    }
    if (isSafariRuntime()) {
      return sendNative(message.payload).catch((e) => ({ ok: false, error: String(e) }));
    }
    sendNative(message.payload)
      .then(sendResponse)
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }

  if (message?.type === "inject_main_world") {
    const tabId = sender.tab?.id;
    if (tabId == null || (sender.frameId != null && sender.frameId !== 0) || !api.scripting?.executeScript) {
      if (isSafariRuntime()) return Promise.resolve({ ok: false });
      sendResponse({ ok: false });
      return false;
    }
    const run = api.scripting
      .executeScript({
        target: { tabId },
        files: ["passkey-inject.js"],
        world: "MAIN",
      })
      .then(() => ({ ok: true }))
      .catch(() => ({ ok: false }));
    if (isSafariRuntime()) {
      return run;
    }
    run.then(sendResponse);
    return true;
  }

  if (message?.type === "webauthn") {
    if (isSafariRuntime()) {
      return handleWebAuthn(message.payload, sender).catch((e) => ({ ok: false, error: String(e) }));
    }
    handleWebAuthn(message.payload, sender)
      .then(sendResponse)
      .catch((e) => sendResponse({ ok: false, error: String(e) }));
    return true;
  }

  return false;
});
