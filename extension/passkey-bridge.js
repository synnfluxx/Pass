(() => {
  const api = globalThis.browser ?? chrome;
  const EVENT_REQ = "pass-webauthn-req-v1";
  const EVENT_RES = "pass-webauthn-res-v1";
  const CLICK_GUARD_MS = 400;

  let activeDismiss = null;
  let activeRequestId = null;

  function webauthnCall(payload) {
    return api.runtime.sendMessage({ type: "webauthn", payload });
  }

  function showPrompt({ requestId, title, subtitle, items, confirmLabel }) {
    if (activeDismiss) {
      return Promise.resolve({ outcome: "fallback" });
    }

    return new Promise((resolve) => {
      const mountPoint = document.documentElement || document.body;
      if (!mountPoint) {
        resolve({ outcome: "fallback" });
        return;
      }

      let finished = false;
      let observer = null;
      let ready = false;

      const host = document.createElement("div");
      const baseCss =
        "all:initial !important;position:fixed !important;top:16px !important;right:16px !important;z-index:2147483647 !important;opacity:1 !important;visibility:visible !important;pointer-events:auto !important;transform:none !important;display:block !important;";
      host.setAttribute("style", baseCss);

      const shadow = host.attachShadow({ mode: "closed" });
      shadow.innerHTML = `
        <style>
          :host { all: initial !important; display: block !important; }
          * { box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", sans-serif; }
          .card {
            width: 316px;
            background: #08080a;
            color: #f5f5f7;
            border: 1px solid rgba(255,255,255,0.16);
            border-radius: 12px;
            padding: 16px;
            box-shadow: 0 18px 48px rgba(0,0,0,0.7);
          }
          .head { display:flex; align-items:center; justify-content:space-between; margin-bottom:10px; }
          .brand { display:flex; align-items:center; gap:8px; }
          .badge {
            width:22px; height:22px; border-radius:6px; background:#e8e8ea; color:#09090b;
            font-weight:700; font-size:11px; display:flex; align-items:center; justify-content:center;
          }
          .title { font-size:13.5px; font-weight:600; }
          .close {
            background:transparent; border:none; color:#8e8e93; cursor:pointer;
            font-size:15px; line-height:1; padding:2px 4px;
          }
          .close:hover { color:#fff; }
          .sub { font-size:12px; color:#8e8e93; margin-bottom:12px; word-break:break-word; }
          .list { display:flex; flex-direction:column; gap:6px; margin-bottom:12px; max-height:160px; overflow:auto; }
          .item {
            background:#141416; border:1px solid rgba(255,255,255,0.12); border-radius:8px;
            padding:8px 10px; color:#f5f5f7; text-align:left; cursor:pointer; font-size:12.5px;
          }
          .item:hover { background:#1e1e22; border-color:rgba(255,255,255,0.28); }
          .item small { display:block; color:#8e8e93; font-size:11px; margin-top:2px; }
          .row { display:flex; gap:8px; }
          .btn {
            flex:1; height:32px; border-radius:8px; font-size:12px; font-weight:600; cursor:pointer;
          }
          .primary { background:#e5e5e7; color:#09090b; border:none; }
          .primary:hover { background:#fff; }
          .secondary { background:transparent; color:#a1a1a6; border:1px solid rgba(255,255,255,0.14); }
          .secondary:hover { color:#fff; }
        </style>
        <div class="card">
          <div class="head">
            <div class="brand">
              <div class="badge">P</div>
              <div class="title"></div>
            </div>
            <button class="close" aria-label="Cancel">×</button>
          </div>
          <div class="sub"></div>
          <div class="list"></div>
          <div class="row"></div>
        </div>
      `;

      const finish = (value) => {
        if (finished) return;
        finished = true;
        if (observer) observer.disconnect();
        window.removeEventListener("keydown", onKeyDown, true);
        if (activeRequestId === requestId) {
          activeDismiss = null;
          activeRequestId = null;
        }
        try {
          host.remove();
        } catch {}
        resolve(value);
      };

      const onKeyDown = (ev) => {
        if (ev.key === "Escape") {
          finish({ outcome: "cancel" });
        }
      };

      activeRequestId = requestId;
      activeDismiss = () => finish({ outcome: "cancel" });

      shadow.querySelector(".title").textContent = title;
      shadow.querySelector(".sub").textContent = subtitle;
      const listEl = shadow.querySelector(".list");
      const rowEl = shadow.querySelector(".row");

      shadow.querySelector(".close").addEventListener("click", (ev) => {
        if (!ev.isTrusted) return;
        finish({ outcome: "cancel" });
      });

      if (items && items.length > 0) {
        for (const item of items) {
          const btn = document.createElement("button");
          btn.className = "item";
          btn.textContent = item.label;
          if (item.sub) {
            const sm = document.createElement("small");
            sm.textContent = item.sub;
            btn.appendChild(sm);
          }
          btn.addEventListener("click", (ev) => {
            if (!ev.isTrusted || !ready) return;
            finish({ outcome: "confirm", selected: item.value });
          });
          listEl.appendChild(btn);
        }
      } else {
        listEl.style.display = "none";
        const okBtn = document.createElement("button");
        okBtn.className = "btn primary";
        okBtn.textContent = confirmLabel || "Continue";
        okBtn.addEventListener("click", (ev) => {
          if (!ev.isTrusted || !ready) return;
          finish({ outcome: "confirm" });
        });
        rowEl.appendChild(okBtn);
      }

      const fallbackBtn = document.createElement("button");
      fallbackBtn.className = "btn secondary";
      fallbackBtn.textContent = "Use Browser";
      fallbackBtn.addEventListener("click", (ev) => {
        if (!ev.isTrusted) return;
        finish({ outcome: "fallback" });
      });
      rowEl.appendChild(fallbackBtn);

      try {
        mountPoint.appendChild(host);
      } catch {
        finish({ outcome: "fallback" });
        return;
      }

      // Cancel immediately if the untrusted page tries to remove or tamper with host styles (clickjacking defense).
      observer = new MutationObserver((mutations) => {
        if (!host.isConnected) {
          finish({ outcome: "cancel" });
          return;
        }
        for (const m of mutations) {
          if (m.target === host && m.type === "attributes") {
            finish({ outcome: "cancel" });
            return;
          }
        }
      });
      observer.observe(mountPoint, { childList: true });
      observer.observe(host, { attributes: true });
      window.addEventListener("keydown", onKeyDown, true);

      // Delay accepting confirm clicks briefly after paint to thwart cursor-baited clickjacking.
      setTimeout(() => {
        ready = true;
      }, CLICK_GUARD_MS);
    });
  }

  document.addEventListener(EVENT_REQ, async (event) => {
    if (window.location.origin === "null") return;
    const raw = event?.detail;
    if (typeof raw !== "string") return;
    let msg;
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object") return;

    if (msg.action === "abort") {
      if (activeRequestId === msg.id && activeDismiss) {
        activeDismiss();
      }
      return;
    }

    const reply = (payload) => {
      try {
        document.dispatchEvent(
          new CustomEvent(EVENT_RES, { detail: JSON.stringify({ id: msg.id, ...payload }) })
        );
      } catch {}
    };

    // Block passive probing on page load before any user gesture; allow after fetch delays in Safari/Chrome.
    if (navigator.userActivation && !navigator.userActivation.isActive && !navigator.userActivation.hasBeenActive) {
      reply({ ok: false, fallback: true });
      return;
    }

    try {
      if (msg.action === "create") {
        const p = msg.payload || {};
        const pre = await webauthnCall({
          action: "passkey_preflight_create",
          rp_id: p.rp_id,
          exclude_credentials: p.exclude_credentials || [],
          user_verification: p.user_verification,
        });
        if (pre?.error_code === "InvalidStateError") {
          reply({ ok: false, error_code: "InvalidStateError" });
          return;
        }
        if (!pre?.ok || !pre.data?.unlocked) {
          reply({ ok: false, fallback: true });
          return;
        }

        const safeUser = String(p.user_name || "account").slice(0, 64);
        const choice = await showPrompt({
          requestId: msg.id,
          title: "Save Passkey in Pass?",
          subtitle: `${pre.data.rp_id} (${safeUser})`,
          confirmLabel: "Save Passkey",
        });
        if (choice.outcome === "cancel") {
          reply({ ok: false, canceled: true });
          return;
        }
        if (choice.outcome !== "confirm") {
          reply({ ok: false, fallback: true });
          return;
        }

        const created = await webauthnCall({
          action: "passkey_create",
          rp_id: p.rp_id,
          rp_name: p.rp_name,
          user_id: p.user_id,
          user_name: p.user_name,
          user_display_name: p.user_display_name,
          challenge: p.challenge,
          exclude_credentials: p.exclude_credentials || [],
          user_verification: p.user_verification,
        });
        if (created?.error_code === "InvalidStateError") {
          reply({ ok: false, error_code: "InvalidStateError" });
          return;
        }
        if (created?.error_code === "NotAllowedError") {
          reply({ ok: false, canceled: true });
          return;
        }
        reply(created?.ok ? { ok: true, data: created.data } : { ok: false, fallback: true });
        return;
      }

      if (msg.action === "get") {
        const p = msg.payload || {};
        const found = await webauthnCall({
          action: "passkey_find",
          rp_id: p.rp_id,
          allow_credentials: p.allow_credentials || [],
          user_verification: p.user_verification,
        });
        const list = found?.ok ? found.data?.passkeys || [] : [];
        if (!list.length) {
          reply({ ok: false, fallback: true });
          return;
        }

        const choice = await showPrompt({
          requestId: msg.id,
          title: "Sign in with Passkey",
          subtitle: found.data.rp_id || window.location.hostname,
          items: list.map((pk) => ({
            label: String(pk.user_display_name || pk.user_name || pk.rp_name).slice(0, 64),
            sub: String(pk.user_name || pk.rp_id).slice(0, 64),
            value: pk.credential_id,
          })),
        });
        if (choice.outcome === "cancel") {
          reply({ ok: false, canceled: true });
          return;
        }
        if (choice.outcome !== "confirm" || !choice.selected) {
          reply({ ok: false, fallback: true });
          return;
        }

        const signed = await webauthnCall({
          action: "passkey_sign",
          credential_id: choice.selected,
          rp_id: p.rp_id,
          challenge: p.challenge,
          user_verification: p.user_verification,
        });
        if (signed?.error_code === "NotAllowedError") {
          reply({ ok: false, canceled: true });
          return;
        }
        reply(signed?.ok ? { ok: true, data: signed.data } : { ok: false, fallback: true });
        return;
      }

      reply({ ok: false, fallback: true });
    } catch {
      reply({ ok: false, fallback: true });
    }
  });

  // Ensure passkey-inject.js runs in the page's MAIN world on Safari & Chrome.
  try {
    const p = api.runtime.sendMessage({ type: "inject_main_world" });
    if (p && typeof p.catch === "function") p.catch(() => {});
  } catch {}
  try {
    const mount = document.head || document.documentElement;
    if (mount) {
      const s = document.createElement("script");
      s.src = api.runtime.getURL("passkey-inject.js");
      s.async = false;
      s.onload = () => s.remove();
      s.onerror = () => s.remove();
      mount.appendChild(s);
    }
  } catch {}
})();
