(() => {
  // Bail out if the browser ignored manifest world="MAIN" and ran us in an isolated extension world.
  if (globalThis.browser?.runtime?.id || globalThis.chrome?.runtime?.id) return;
  if (!navigator.credentials) return;
  const INSTALL_GUARD = Symbol.for("__pass_webauthn_installed_v1");
  if (navigator.credentials[INSTALL_GUARD]) return;
  try {
    Object.defineProperty(navigator.credentials, INSTALL_GUARD, { value: true });
  } catch {}

  // Capture intrinsics at document_start so page scripts cannot tamper with them.
  const NativePromise = Promise;
  const NativeMap = Map;
  const NativeUint8Array = Uint8Array;
  const NativeArrayBuffer = ArrayBuffer;
  const NativeArrayFrom = Array.from;
  const NativeObjectHasOwn = Object.hasOwn;
  const NativeSetPrototypeOf = Object.setPrototypeOf;
  const NativeToString = Object.prototype.toString;
  const NativeJSONStringify = JSON.stringify;
  const NativeJSONParse = JSON.parse;
  const NativeCustomEvent = CustomEvent;
  const nativeDocDispatch = Document.prototype.dispatchEvent.bind(document);
  const nativeDocAddListener = Document.prototype.addEventListener.bind(document);
  const nativeBtoa = window.btoa.bind(window);
  const nativeAtob = window.atob.bind(window);
  const nativeSetTimeout = window.setTimeout.bind(window);
  const nativeClearTimeout = window.clearTimeout.bind(window);
  const NativeDOMException = DOMException;
  const NativePublicKeyCredential = typeof PublicKeyCredential !== "undefined" ? PublicKeyCredential : null;
  const NativeAttestationResponse =
    typeof AuthenticatorAttestationResponse !== "undefined" ? AuthenticatorAttestationResponse : null;
  const NativeAssertionResponse =
    typeof AuthenticatorAssertionResponse !== "undefined" ? AuthenticatorAssertionResponse : null;

  const credsProto =
    typeof CredentialsContainer !== "undefined" && CredentialsContainer.prototype
      ? CredentialsContainer.prototype
      : null;
  const rawCreate = credsProto?.create ?? navigator.credentials.create;
  const rawGet = credsProto?.get ?? navigator.credentials.get;
  const origCreate = (options) => rawCreate.call(navigator.credentials, options);
  const origGet = (options) => rawGet.call(navigator.credentials, options);

  const EVENT_REQ = "pass-webauthn-req-v1";
  const EVENT_RES = "pass-webauthn-res-v1";
  const BRIDGE_TIMEOUT_MS = 90000;
  let reqCounter = 1;
  const inflight = new NativeMap();

  nativeDocAddListener(EVENT_RES, (event) => {
    const raw = event?.detail;
    if (typeof raw !== "string") return;
    let msg;
    try {
      msg = NativeJSONParse(raw);
    } catch {
      return;
    }
    if (!msg || typeof msg !== "object" || !NativeObjectHasOwn(msg, "id")) return;
    const entry = inflight.get(msg.id);
    if (entry) {
      inflight.delete(msg.id);
      nativeClearTimeout(entry.timer);
      entry.resolve(msg);
    }
  });

  function sendAbort(id) {
    if (window.location.origin === "null") return;
    try {
      nativeDocDispatch(new NativeCustomEvent(EVENT_REQ, { detail: NativeJSONStringify({ id, action: "abort" }) }));
    } catch {}
  }

  function askBridge(action, payload, signal, timeoutMs) {
    if (window.location.origin === "null") {
      return NativePromise.resolve({ ok: false, fallback: true });
    }
    return new NativePromise((resolve, reject) => {
      if (signal?.aborted) {
        reject(signal.reason ?? new NativeDOMException("The operation was aborted.", "AbortError"));
        return;
      }

      const id = reqCounter++;
      const effectiveTimeout =
        typeof timeoutMs === "number" && timeoutMs > 0
          ? Math.min(timeoutMs, BRIDGE_TIMEOUT_MS)
          : BRIDGE_TIMEOUT_MS;

      const onAbort = () => {
        if (inflight.has(id)) {
          inflight.delete(id);
          nativeClearTimeout(timer);
          sendAbort(id);
          reject(signal.reason ?? new NativeDOMException("The operation was aborted.", "AbortError"));
        }
      };

      const cleanupResolve = (val) => {
        signal?.removeEventListener("abort", onAbort);
        resolve(val);
      };

      const timer = nativeSetTimeout(() => {
        if (inflight.has(id)) {
          inflight.delete(id);
          signal?.removeEventListener("abort", onAbort);
          sendAbort(id);
          resolve({ ok: false, fallback: true });
        }
      }, effectiveTimeout);

      inflight.set(id, { resolve: cleanupResolve, timer });
      signal?.addEventListener("abort", onAbort, { once: true });

      try {
        nativeDocDispatch(
          new NativeCustomEvent(EVENT_REQ, { detail: NativeJSONStringify({ id, action, payload }) })
        );
      } catch {
        inflight.delete(id);
        nativeClearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        resolve({ ok: false, fallback: true });
      }
    });
  }

  function toUint8Array(buf) {
    if (!buf) return null;
    if (buf instanceof NativeUint8Array) return buf;
    if (NativeArrayBuffer.isView(buf)) {
      return new NativeUint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    if (buf instanceof NativeArrayBuffer || NativeToString.call(buf) === "[object ArrayBuffer]") {
      return new NativeUint8Array(buf);
    }
    return null;
  }

  function b64urlEncode(bytes) {
    const u8 = toUint8Array(bytes);
    if (!u8 || u8.length === 0) return null;
    let bin = "";
    for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
    return nativeBtoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function b64urlDecode(str) {
    if (typeof str !== "string" || !str) return null;
    const pad = str.length % 4 === 0 ? "" : "=".repeat(4 - (str.length % 4));
    const b64 = (str + pad).replace(/-/g, "+").replace(/_/g, "/");
    const bin = nativeAtob(b64);
    const out = new NativeUint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function encodeCredIdList(list) {
    if (!list) return [];
    const out = [];
    for (const item of NativeArrayFrom(list)) {
      const encoded = b64urlEncode(item?.id);
      if (encoded) out.push(encoded);
    }
    return out;
  }

  const wrappedCreate = async function (options) {
    const pk = options && typeof options === "object" ? options.publicKey : null;
    if (!pk || typeof pk !== "object") {
      return origCreate(options);
    }

    const signal = options.signal;
    if (signal?.aborted) {
      throw signal.reason ?? new NativeDOMException("The operation was aborted.", "AbortError");
    }

    // Respect cross-platform roaming key requests (let browser handle security keys).
    const attachment = pk.authenticatorSelection?.authenticatorAttachment;
    if (attachment === "cross-platform") {
      return origCreate(options);
    }

    const rawParams = pk.pubKeyCredParams ? NativeArrayFrom(pk.pubKeyCredParams) : [];
    const supportsES256 =
      rawParams.length === 0 ||
      rawParams.some((p) => p && p.type === "public-key" && p.alg === -7);
    if (!supportsES256) {
      return origCreate(options);
    }

    const challengeB64 = b64urlEncode(pk.challenge);
    const userObj = pk.user;
    const userIdB64 = b64urlEncode(userObj?.id);
    if (!challengeB64 || !userIdB64) {
      return origCreate(options);
    }

    const rpObj = pk.rp;
    // Per spec, explicit empty rp.id is invalid; let native create reject it.
    if (rpObj && NativeObjectHasOwn(rpObj, "id") && rpObj.id === "") {
      return origCreate(options);
    }

    const res = await askBridge(
      "create",
      {
        rp_id: rpObj?.id || window.location.hostname,
        rp_name: rpObj?.name || window.location.hostname,
        user_id: userIdB64,
        user_name: typeof userObj?.name === "string" ? userObj.name : "",
        user_display_name:
          typeof userObj?.displayName === "string" ? userObj.displayName : userObj?.name || "",
        challenge: challengeB64,
        exclude_credentials: encodeCredIdList(pk.excludeCredentials),
        user_verification: pk.authenticatorSelection?.userVerification || "preferred",
      },
      signal,
      pk.timeout
    );

    if (res?.error_code === "InvalidStateError") {
      throw new NativeDOMException(
        "The authenticator was previously registered.",
        "InvalidStateError"
      );
    }
    if (res?.canceled) {
      throw new NativeDOMException("The operation was canceled by the user.", "NotAllowedError");
    }
    if (!res || res.fallback || !res.ok || !res.data?.client_data_json_b64url) {
      return origCreate(options);
    }

    const data = res.data;
    const rawIdBytes = b64urlDecode(data.credential_id);
    const attBytes = b64urlDecode(data.attestation_object_b64url);
    const authBytes = b64urlDecode(data.authenticator_data_b64url);
    const spkiBytes = b64urlDecode(data.public_key_spki_b64url);
    const clientBytes = b64urlDecode(data.client_data_json_b64url);
    if (!rawIdBytes || !attBytes || !authBytes || !spkiBytes || !clientBytes) {
      return origCreate(options);
    }

    const response = {
      clientDataJSON: clientBytes.buffer,
      attestationObject: attBytes.buffer,
      getTransports: () => ["internal"],
      getAuthenticatorData: () => authBytes.buffer,
      getPublicKey: () => spkiBytes.buffer,
      getPublicKeyAlgorithm: () => -7,
    };
    if (NativeAttestationResponse) {
      try {
        NativeSetPrototypeOf(response, NativeAttestationResponse.prototype);
      } catch {}
    }

    const cred = {
      id: data.credential_id,
      rawId: rawIdBytes.buffer,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: data.credential_id,
        rawId: data.credential_id,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: data.client_data_json_b64url,
          attestationObject: data.attestation_object_b64url,
          authenticatorData: data.authenticator_data_b64url,
          publicKey: data.public_key_spki_b64url,
          publicKeyAlgorithm: -7,
          transports: ["internal"],
        },
        clientExtensionResults: {},
      }),
    };

    if (NativePublicKeyCredential) {
      try {
        NativeSetPrototypeOf(cred, NativePublicKeyCredential.prototype);
      } catch {}
    }
    return cred;
  };

  const wrappedGet = async function (options) {
    const pk = options && typeof options === "object" ? options.publicKey : null;
    if (!pk || typeof pk !== "object") {
      return origGet(options);
    }

    // Never hijack passive Conditional UI autofill calls triggered automatically on page load.
    if (options.mediation === "conditional") {
      return origGet(options);
    }

    const signal = options.signal;
    if (signal?.aborted) {
      throw signal.reason ?? new NativeDOMException("The operation was aborted.", "AbortError");
    }

    const challengeB64 = b64urlEncode(pk.challenge);
    if (!challengeB64) {
      return origGet(options);
    }

    const res = await askBridge(
      "get",
      {
        rp_id: pk.rpId || window.location.hostname,
        allow_credentials: encodeCredIdList(pk.allowCredentials),
        challenge: challengeB64,
        user_verification: pk.userVerification || "preferred",
      },
      signal,
      pk.timeout
    );

    if (res?.canceled) {
      throw new NativeDOMException("The operation was canceled by the user.", "NotAllowedError");
    }
    if (!res || res.fallback || !res.ok || !res.data?.client_data_json_b64url) {
      return origGet(options);
    }

    const data = res.data;
    const rawIdBytes = b64urlDecode(data.credential_id);
    const authBytes = b64urlDecode(data.authenticator_data_b64url);
    const sigBytes = b64urlDecode(data.signature_b64url);
    const clientBytes = b64urlDecode(data.client_data_json_b64url);
    const userHandleBytes = data.user_handle_b64url ? b64urlDecode(data.user_handle_b64url) : null;
    if (!rawIdBytes || !authBytes || !sigBytes || !clientBytes) {
      return origGet(options);
    }

    const response = {
      clientDataJSON: clientBytes.buffer,
      authenticatorData: authBytes.buffer,
      signature: sigBytes.buffer,
      userHandle: userHandleBytes ? userHandleBytes.buffer : null,
    };
    if (NativeAssertionResponse) {
      try {
        NativeSetPrototypeOf(response, NativeAssertionResponse.prototype);
      } catch {}
    }

    const cred = {
      id: data.credential_id,
      rawId: rawIdBytes.buffer,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: data.credential_id,
        rawId: data.credential_id,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: data.client_data_json_b64url,
          authenticatorData: data.authenticator_data_b64url,
          signature: data.signature_b64url,
          userHandle: data.user_handle_b64url || null,
        },
        clientExtensionResults: {},
      }),
    };

    if (NativePublicKeyCredential) {
      try {
        NativeSetPrototypeOf(cred, NativePublicKeyCredential.prototype);
      } catch {}
    }
    return cred;
  };

  if (credsProto) {
    try {
      credsProto.create = wrappedCreate;
      credsProto.get = wrappedGet;
    } catch {}
  }
  try {
    navigator.credentials.create = wrappedCreate;
    navigator.credentials.get = wrappedGet;
  } catch {}
})();
