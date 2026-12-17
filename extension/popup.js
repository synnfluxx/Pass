const api = globalThis.browser ?? chrome;

const lockView = document.getElementById("lock-view");
const vaultView = document.getElementById("vault-view");
const unlockForm = document.getElementById("unlock-form");
const unlockBtn = document.getElementById("unlock-btn");
const touchIdBtn = document.getElementById("touchid-btn");
const masterInput = document.getElementById("master-password");
const lockError = document.getElementById("lock-error");
const hostHint = document.getElementById("host-hint");
const searchWrap = document.getElementById("search-wrap");
const searchInput = document.getElementById("search-input");
const entriesList = document.getElementById("entries-list");
const domainPill = document.getElementById("domain-pill");
const toastEl = document.getElementById("toast");
const lockBtn = document.getElementById("lock-btn");
const tabLogins = document.getElementById("tab-logins");
const tabPasskeys = document.getElementById("tab-passkeys");

let currentTabId = null;
let currentOrigin = "";
let currentDomain = "";
let currentProtocol = "";
let activeTab = "logins";
let toastTimer = null;
let searchTimer = null;
let loadSeq = 0;

function isSafariRuntime() {
  try {
    return api.runtime.getURL("").startsWith("safari-web-extension://");
  } catch {
    return false;
  }
}

async function nativeCall(payload) {
  try {
    const res = await api.runtime.sendMessage({ type: "popup", payload });
    return res ?? { ok: false, error: "No response from background" };
  } catch (e) {
    return { ok: false, error: String(e) };
  }
}

function showToast(text) {
  toastEl.textContent = text;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    toastEl.textContent = "";
  }, 2600);
}

function monogram(title) {
  const clean = (title || "").trim();
  if (!clean) return "??";
  const chars = [...clean];
  const uppers = chars.filter((c) => c >= "A" && c <= "Z");
  if (uppers.length >= 2) return uppers.slice(0, 2).join("");
  if (clean.toLowerCase() === "dropbox") return "DB";
  return chars.slice(0, 2).join("").toUpperCase();
}

function parseTabUrl(rawUrl) {
  try {
    const u = new URL(rawUrl || "");
    if (u.protocol !== "https:" && u.protocol !== "http:") {
      return { origin: "", domain: "", protocol: "" };
    }
    return {
      origin: u.origin,
      domain: u.hostname.replace(/^www\./, "").toLowerCase(),
      protocol: u.protocol,
    };
  } catch {
    return { origin: "", domain: "", protocol: "" };
  }
}

async function copyTextFromPromise(textPromise) {
  // ClipboardItem with a Promise preserves transient user activation across async calls in Safari.
  if (typeof ClipboardItem !== "undefined" && navigator.clipboard?.write) {
    try {
      const item = new ClipboardItem({
        "text/plain": textPromise.then((t) => new Blob([t], { type: "text/plain" })),
      });
      await navigator.clipboard.write([item]);
      return true;
    } catch {
      // Fall through to writeText
    }
  }
  const text = await textPromise;
  await navigator.clipboard.writeText(text);
  return true;
}

async function init() {
  try {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    if (tab) {
      currentTabId = tab.id;
      const parsed = parseTabUrl(tab.url);
      currentOrigin = parsed.origin;
      currentDomain = parsed.domain;
      currentProtocol = parsed.protocol;
      domainPill.textContent = parsed.domain || "";
    }
  } catch {}

  const res = await nativeCall({ action: "status" });
  if (!res?.ok) {
    showLock(res?.error || "Cannot connect to Pass native host", true);
    return;
  }

  if (res.data?.unlocked) {
    showVault();
    await loadActiveTab();
  } else {
    touchIdBtn.classList.toggle("hidden", !res.data?.touch_id_supported);
    showLock();
  }
}

function showLock(errMsg = "", showInstallHint = false) {
  vaultView.classList.add("hidden");
  lockView.classList.remove("hidden");
  if (errMsg) {
    lockError.textContent = errMsg;
    lockError.classList.remove("hidden");
  } else {
    lockError.classList.add("hidden");
  }
  if (showInstallHint) {
    hostHint.textContent = isSafariRuntime()
      ? "Enable Pass for Safari in Safari Settings → Extensions and allow access to websites."
      : "Run ./scripts/install_extension_host.sh <EXTENSION_ID> to connect the local Rust host.";
    hostHint.classList.remove("hidden");
  } else {
    hostHint.classList.add("hidden");
  }
  masterInput.focus();
}

function showVault() {
  lockView.classList.add("hidden");
  vaultView.classList.remove("hidden");
  searchInput.focus();
}

touchIdBtn.addEventListener("click", async () => {
  if (touchIdBtn.disabled) return;
  lockError.classList.add("hidden");
  touchIdBtn.disabled = true;
  touchIdBtn.textContent = "Waiting for Touch ID…";
  try {
    const res = await nativeCall({ action: "unlock_touch_id" });
    if (!res?.ok) {
      showLock(res?.error || "Touch ID failed");
      return;
    }
    showVault();
    await loadActiveTab();
  } finally {
    touchIdBtn.disabled = false;
    touchIdBtn.textContent = "Unlock with Touch ID";
  }
});

unlockForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (unlockBtn.disabled) return;
  lockError.classList.add("hidden");
  const pw = masterInput.value;
  masterInput.value = "";
  unlockBtn.disabled = true;
  unlockBtn.textContent = "Unlocking…";
  try {
    const res = await nativeCall({ action: "unlock", master_password: pw });
    if (!res?.ok) {
      showLock(res?.error || "Unlock failed");
      return;
    }
    showVault();
    await loadActiveTab();
  } finally {
    unlockBtn.disabled = false;
    unlockBtn.textContent = "Unlock";
  }
});

lockBtn.addEventListener("click", async () => {
  await nativeCall({ action: "lock" });
  entriesList.innerHTML = "";
  searchInput.value = "";
  showLock();
});

tabLogins.addEventListener("click", () => {
  activeTab = "logins";
  tabLogins.classList.add("active");
  tabPasskeys.classList.remove("active");
  searchWrap.classList.remove("hidden");
  loadActiveTab();
});

tabPasskeys.addEventListener("click", () => {
  activeTab = "passkeys";
  tabPasskeys.classList.add("active");
  tabLogins.classList.remove("active");
  searchWrap.classList.add("hidden");
  loadActiveTab();
});

searchInput.addEventListener("input", () => {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => {
    loadEntries(searchInput.value);
  }, 120);
});

async function loadActiveTab() {
  if (activeTab === "passkeys") {
    await loadPasskeys();
  } else {
    await loadEntries(searchInput.value);
  }
}

async function loadEntries(query = "") {
  const seq = ++loadSeq;
  const res = await nativeCall({ action: "list", domain: currentDomain, query });
  if (seq !== loadSeq) return;
  if (!res?.ok) {
    if (res?.error === "Vault is locked") showLock();
    else showToast(res?.error || "Failed to load entries");
    return;
  }
  renderEntries(res.data?.entries || []);
}

async function loadPasskeys() {
  const seq = ++loadSeq;
  const res = await nativeCall({ action: "passkey_list" });
  if (seq !== loadSeq) return;
  if (!res?.ok) {
    if (res?.error === "Vault is locked") showLock();
    else showToast(res?.error || "Failed to load passkeys");
    return;
  }
  renderPasskeys(res.data?.passkeys || []);
}

function renderEntries(entries) {
  entriesList.innerHTML = "";
  if (!entries.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No matching entries";
    entriesList.appendChild(empty);
    return;
  }

  for (const entry of entries) {
    const row = document.createElement("div");
    row.className = `entry-row${entry.matched ? " matched" : ""}`;

    const badge = document.createElement("div");
    badge.className = "monogram";
    badge.textContent = monogram(entry.title);

    const meta = document.createElement("div");
    meta.className = "meta";

    const title = document.createElement("div");
    title.className = "title";
    title.textContent = entry.title;

    const user = document.createElement("div");
    user.className = "user";
    user.textContent = entry.username || entry.subtitle || "";

    meta.append(title, user);

    const actions = document.createElement("div");
    actions.className = "actions";

    const fillBtn = document.createElement("button");
    fillBtn.className = "btn-chip fill";
    fillBtn.textContent = "Fill";
    fillBtn.addEventListener("click", () => fillEntry(entry));
    actions.appendChild(fillBtn);

    const userBtn = document.createElement("button");
    userBtn.className = "btn-chip";
    userBtn.textContent = "User";
    userBtn.addEventListener("click", () => copyField(entry.id, "username"));
    actions.appendChild(userBtn);

    if (entry.has_totp) {
      const totpBtn = document.createElement("button");
      totpBtn.className = "btn-chip";
      totpBtn.textContent = "2FA";
      totpBtn.addEventListener("click", () => copyField(entry.id, "totp"));
      actions.appendChild(totpBtn);
    }

    row.append(badge, meta, actions);
    entriesList.appendChild(row);
  }
}

function renderPasskeys(passkeys) {
  entriesList.innerHTML = "";
  if (!passkeys.length) {
    const empty = document.createElement("div");
    empty.className = "empty";
    empty.textContent = "No passkeys saved yet";
    entriesList.appendChild(empty);
    return;
  }

  for (const pk of passkeys) {
    const row = document.createElement("div");
    const isMatch = currentDomain && (currentDomain === pk.rp_id || currentDomain.endsWith(`.${pk.rp_id}`));
    row.className = `entry-row${isMatch ? " matched" : ""}`;

    const badge = document.createElement("div");
    badge.className = "monogram";
    badge.textContent = monogram(pk.rp_name || pk.rp_id);

    const meta = document.createElement("div");
    meta.className = "meta";

    const title = document.createElement("div");
    title.className = "title";
    title.textContent = pk.rp_name || pk.rp_id;

    const user = document.createElement("div");
    user.className = "user";
    user.textContent = pk.user_name || pk.rp_id;

    meta.append(title, user);

    const actions = document.createElement("div");
    actions.className = "actions";

    const delBtn = document.createElement("button");
    delBtn.className = "btn-chip danger";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", async () => {
      const res = await nativeCall({ action: "passkey_delete", entry_id: pk.id });
      if (res?.ok) {
        showToast("Passkey deleted");
        await loadPasskeys();
      } else {
        showToast(res?.error || "Delete failed");
      }
    });
    actions.appendChild(delBtn);

    row.append(badge, meta, actions);
    entriesList.appendChild(row);
  }
}

async function copyField(entryId, field) {
  let label = "Copied";
  try {
    const valuePromise = nativeCall({ action: "get", entry_id: entryId }).then((res) => {
      if (!res?.ok) throw new Error(res?.error || "Error");
      if (field === "totp") {
        const code = res.data?.totp?.code;
        if (!code) throw new Error("No 2FA code");
        label = `2FA copied (${res.data.totp.remaining_seconds}s)`;
        return code;
      }
      if (field === "username") {
        label = "Username copied";
        return res.data?.username || "";
      }
      label = "Password copied";
      return res.data?.password || "";
    });
    await copyTextFromPromise(valuePromise);
    showToast(label);
  } catch (e) {
    showToast(e?.message || "Copy failed");
  }
}

async function fillEntry(entry) {
  if (!currentTabId) {
    showToast("No active web tab");
    return;
  }

  // Re-verify tab URL before injecting credentials (prevents TOCTOU if tab navigated).
  let liveTab;
  try {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    liveTab = tab;
  } catch {
    showToast("Cannot access active tab");
    return;
  }

  const parsed = parseTabUrl(liveTab?.url);
  if (!parsed.origin || parsed.origin !== currentOrigin) {
    showToast("Page changed — reopen Pass");
    return;
  }

  const isPlainHttp = parsed.protocol === "http:" && parsed.domain !== "localhost";
  if (isPlainHttp || !entry.matched) {
    const reason = isPlainHttp
      ? `Fill "${entry.title}" on insecure HTTP page ${parsed.domain}?`
      : `"${entry.title}" does not match ${parsed.domain}. Fill anyway?`;
    if (!window.confirm(reason)) {
      return;
    }
  }

  const res = await nativeCall({ action: "get", entry_id: entry.id });
  if (!res?.ok) {
    showToast(res?.error || "Error");
    return;
  }

  const { username, password, totp } = res.data;
  let fillResult = { filledUser: false, filledPass: false };
  try {
    const injected = await api.scripting.executeScript({
      target: { tabId: currentTabId },
      args: [username || "", password || ""],
      func: (userVal, passVal) => {
        const setVal = (el, val) => {
          const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
          if (setter) setter.call(el, val);
          else el.value = val;
          el.dispatchEvent(new Event("input", { bubbles: true }));
          el.dispatchEvent(new Event("change", { bubbles: true }));
        };

        const isVisible = (el) => {
          if (el.disabled || el.readOnly) return false;
          const style = window.getComputedStyle(el);
          if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity) === 0) {
            return false;
          }
          const r = el.getBoundingClientRect();
          return r.width > 1 && r.height > 1;
        };

        const inputs = [...document.querySelectorAll("input")].filter(isVisible);
        const passInput = inputs.find((el) => el.type === "password");
        const scope = passInput?.form
          ? inputs.filter((el) => el.form === passInput.form)
          : inputs;

        const userTypes = new Set(["text", "email", "tel", ""]);
        const isUserCandidate = (el) =>
          el !== passInput && userTypes.has((el.type || "").toLowerCase());

        const hasToken = (attr, token) =>
          (attr || "").toLowerCase().split(/\s+/).includes(token);

        const userInput =
          scope.find(
            (el) =>
              isUserCandidate(el) &&
              (el.type === "email" ||
                hasToken(el.autocomplete, "username") ||
                hasToken(el.autocomplete, "email") ||
                /user|email|login|identifier/i.test(`${el.name} ${el.id} ${el.placeholder}`))
          ) ||
          (passInput
            ? scope
                .slice(0, scope.indexOf(passInput))
                .reverse()
                .find((el) => isUserCandidate(el))
            : null);

        let filledUser = false;
        let filledPass = false;
        if (userInput && userVal) {
          setVal(userInput, userVal);
          filledUser = true;
        }
        if (passInput && passVal) {
          setVal(passInput, passVal);
          filledPass = true;
        }
        return { filledUser, filledPass };
      },
    });
    fillResult = injected?.[0]?.result || fillResult;
  } catch {
    showToast("Cannot fill this page");
    return;
  }

  if (!fillResult.filledUser && !fillResult.filledPass) {
    showToast("No login fields found");
    return;
  }

  if (totp?.code) {
    try {
      await navigator.clipboard.writeText(totp.code);
      showToast("Filled + 2FA copied");
    } catch {
      showToast("Filled (click 2FA to copy code)");
    }
  } else {
    showToast("Filled");
  }
}

init();
