(() => {
  'use strict';
  const PRIOR = window.__polkeyAudit;
  const STATE = PRIOR ? PRIOR.state : {
    installedAt: new Date().toISOString(),
    events: [],
    nativeCredentials: null,
    wrapped: false,
    installs: 0,
  };
  STATE.installs = (STATE.installs || 0) + 1;

  function safe(v) {
    try { return JSON.parse(JSON.stringify(v)); } catch (_) { return String(v); }
  }

  function bufInfo(value) {
    try {
      if (value == null) return { type: String(value), value: null };
      if (value instanceof ArrayBuffer) {
        const u8 = new Uint8Array(value);
        return { type: 'ArrayBuffer', byteLength: value.byteLength, b64: btoa(String.fromCharCode(...u8)) };
      }
      if (ArrayBuffer.isView(value)) {
        const u8 = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
        return { type: (value.constructor && value.constructor.name) || 'ArrayBufferView', byteLength: value.byteLength, b64: btoa(String.fromCharCode(...u8)) };
      }
      if (typeof value === 'string') return { type: 'string', value };
      if (Array.isArray(value)) return { type: 'array', value: value.map(bufInfo) };
      if (typeof value === 'object') {
        const out = {};
        for (const [k, val] of Object.entries(value)) {
          if (val instanceof ArrayBuffer || ArrayBuffer.isView(val)) out[k] = bufInfo(val);
          else if (val && typeof val === 'object') out[k] = bufInfo(val);
          else out[k] = safe(val);
        }
        return out;
      }
      return { type: typeof value, value: safe(value) };
    } catch (e) {
      return { type: 'unserializable', error: String(e) };
    }
  }

  function summarizePublicKeyOptions(options) {
    if (!options || !options.publicKey) return null;
    const pk = options.publicKey;
    const normalizeCred = (c) => ({
      type: c && c.type,
      id: c && c.id ? bufInfo(c.id) : null,
      transports: (c && c.transports) || null,
    });
    return {
      rp: pk.rp ? safe(pk.rp) : null,
      rpId: pk.rp ? pk.rp.id : (pk.rpId || null),
      user: pk.user ? { id: pk.user.id ? bufInfo(pk.user.id) : null, name: pk.user.name, displayName: pk.user.displayName } : null,
      challenge: pk.challenge ? bufInfo(pk.challenge) : null,
      pubKeyCredParams: safe(pk.pubKeyCredParams || null),
      timeout: pk.timeout,
      attestation: pk.attestation,
      authenticatorSelection: safe(pk.authenticatorSelection || null),
      excludeCredentials: Array.isArray(pk.excludeCredentials) ? pk.excludeCredentials.map(normalizeCred) : null,
      allowCredentials: Array.isArray(pk.allowCredentials) ? pk.allowCredentials.map(normalizeCred) : null,
      userVerification: pk.userVerification || (pk.authenticatorSelection && pk.authenticatorSelection.userVerification) || null,
      extensions: safe(pk.extensions || null),
    };
  }

  function summarizeCredential(cred) {
    if (!cred) return null;
    const out = {
      id: cred.id,
      type: cred.type,
      rawId: cred.rawId ? bufInfo(cred.rawId) : null,
      authenticatorAttachment: cred.authenticatorAttachment || null,
      response: null,
      clientExtensionResults: typeof cred.getClientExtensionResults === 'function' ? safe(cred.getClientExtensionResults()) : null,
    };
    const r = cred.response;
    if (r) {
      out.response = {
        clientDataJSON: r.clientDataJSON ? bufInfo(r.clientDataJSON) : null,
        authenticatorData: r.authenticatorData ? bufInfo(r.authenticatorData) : null,
        signature: r.signature ? bufInfo(r.signature) : null,
        userHandle: r.userHandle ? bufInfo(r.userHandle) : null,
        attestationObject: r.attestationObject ? bufInfo(r.attestationObject) : null,
        transports: typeof r.getTransports === 'function' ? safe(r.getTransports()) : null,
        publicKeyAlgorithm: r.getPublicKeyAlgorithm ? r.getPublicKeyAlgorithm() : undefined,
        publicKey: r.getPublicKey ? bufInfo(r.getPublicKey()) : undefined,
        authenticatorDataDirect: r.getAuthenticatorData ? bufInfo(r.getAuthenticatorData()) : undefined,
      };
    }
    return out;
  }

  function emit(kind, detail) {
    const entry = { ts: new Date().toISOString(), kind, detail };
    STATE.events.push(entry);
    try { console.log('[POLKEY-AUDIT]', kind, detail); } catch (_) {}
    try { window.postMessage({ __polkeyAudit: true, kind, detail: safe(detail), ts: entry.ts }, '*'); } catch (_) {}
    try { window.dispatchEvent(new CustomEvent('polkey-audit', { detail: entry })); } catch (_) {}
    try {
      const pre = document.getElementById('audit-log');
      if (pre) { pre.textContent += JSON.stringify(entry, null, 2) + '\n\n'; pre.scrollTop = pre.scrollHeight; }
    } catch (_) {}
  }

  function isNativeFunction(fn) {
    try { return typeof fn === 'function' && Function.prototype.toString.call(fn).includes('[native code]'); }
    catch (_) { return false; }
  }

  function classify(fn) {
    let f = fn;
    let auditDepth = 0;
    let nonAuditWrapper = false;
    const seen = new Set();
    while (typeof f === 'function' && !seen.has(f)) {
      seen.add(f);
      if (f.__polkeyAuditWrapper) {
        auditDepth++;
        f = f.__polkeyAuditOriginal;
        continue;
      }
      if (isNativeFunction(f)) return { baseNative: true, auditDepth, nonAuditWrapper, extensionWrapped: nonAuditWrapper };
      nonAuditWrapper = true;
      break;
    }
    return { baseNative: false, auditDepth, nonAuditWrapper: true, extensionWrapped: true };
  }

  function captureStack() {
    try { throw new Error('stack'); } catch (e) { return String(e.stack || '').split('\n').slice(0, 6).join('\n'); }
  }

  function tagWrapper(wrapper, kind, original) {
    try {
      Object.defineProperty(wrapper, '__polkeyAuditWrapper', { value: true, configurable: true });
      Object.defineProperty(wrapper, '__polkeyAuditOriginal', { value: original, configurable: true });
      Object.defineProperty(wrapper, '__polkeyAuditKind', { value: kind, configurable: true });
      Object.defineProperty(wrapper, 'name', { value: kind, configurable: true });
    } catch (_) {}
    return wrapper;
  }

  function wrapCredentials() {
    const creds = navigator.credentials;
    if (!creds) {
      emit('webauthn.status', { present: false, reason: 'navigator.credentials missing' });
      return;
    }
    const preCreate = creds.create;
    const preGet = creds.get;
    const createProvenance = classify(preCreate);
    const getProvenance = classify(preGet);
    STATE.nativeCredentials = {
      create: preCreate,
      get: preGet,
      createProvenance,
      getProvenance,
      credentialsToString: (() => { try { return creds.toString(); } catch (e) { return String(e); } })(),
    };
    emit('webauthn.status', {
      present: true,
      polkeyPasskeysFlag: !!window.__polkeyPasskeys,
      createProvenance,
      getProvenance,
      extensionWrapped: !!(createProvenance.extensionWrapped || getProvenance.extensionWrapped || window.__polkeyPasskeys),
      createToString: (() => { try { return Function.prototype.toString.call(preCreate).slice(0, 80); } catch (e) { return String(e); } })(),
      note: 'extensionWrapped=true means a non-native (non-audit) wrapper is in the credentials.create/get chain.',
    });

    const origCreate = preCreate.bind(creds);
    const origGet = preGet.bind(creds);

    const wrappedCreate = tagWrapper(async function wrappedCreate(options) {
      emit('webauthn.create.request', {
        options: summarizePublicKeyOptions(options),
        wrappedByAuditHook: true,
        underlyingCreateNative: createProvenance.baseNative && createProvenance.auditDepth <= STATE.installs,
        provenance: createProvenance,
        stack: captureStack(),
      });
      try {
        const cred = await origCreate(options);
        emit('webauthn.create.response', { credential: summarizeCredential(cred) });
        return cred;
      } catch (err) {
        emit('webauthn.create.error', { name: err && err.name, message: err && err.message, stack: String((err && err.stack) || '') });
        throw err;
      }
    }, 'create', preCreate);

    const wrappedGet = tagWrapper(async function wrappedGet(options) {
      const isConditional = !!(options && options.mediation === 'conditional');
      emit('webauthn.get.request', {
        mediation: (options && options.mediation) || null,
        conditionalUI: isConditional,
        options: summarizePublicKeyOptions(options),
        wrappedByAuditHook: true,
        underlyingGetNative: getProvenance.baseNative && getProvenance.auditDepth <= STATE.installs,
        provenance: getProvenance,
        stack: captureStack(),
      });
      try {
        const cred = await origGet(options);
        emit('webauthn.get.response', { credential: summarizeCredential(cred), conditionalUI: isConditional });
        return cred;
      } catch (err) {
        emit('webauthn.get.error', { name: err && err.name, message: err && err.message, stack: String((err && err.stack) || ''), conditionalUI: isConditional });
        throw err;
      }
    }, 'get', preGet);

    creds.create = wrappedCreate;
    creds.get = wrappedGet;
    STATE.wrapped = true;
  }

  function describeInput(el) {
    if (!el) return null;
    const rect = el.getBoundingClientRect ? el.getBoundingClientRect() : null;
    const style = window.getComputedStyle ? window.getComputedStyle(el) : null;
    const visible = !!(rect && rect.width > 0 && rect.height > 0 && style && style.visibility !== 'hidden' && style.display !== 'none' && parseFloat(style.opacity || '1') > 0);
    const offscreen = !!(rect && (rect.bottom < 0 || rect.right < 0 || rect.top > (window.innerHeight || 0) || rect.left > (window.innerWidth || 0)));
    return {
      tag: el.tagName,
      type: el.type,
      id: el.id || null,
      name: el.name || null,
      autocomplete: el.autocomplete || null,
      isConnected: !!el.isConnected,
      visible,
      offscreen,
      opacity: style ? style.opacity : null,
      rect: rect ? { x: rect.x, y: rect.y, w: rect.width, h: rect.height } : null,
      form: el.form ? { id: el.form.id || null, action: el.form.action || null } : null,
      hasValue: !!el.value,
      valueLength: (el.value || '').length,
    };
  }

  function wrapValueSetter() {
    const proto = window.HTMLInputElement && window.HTMLInputElement.prototype;
    if (!proto) return;
    const desc = Object.getOwnPropertyDescriptor(proto, 'value');
    if (!desc || !desc.set || !desc.get) return;
    if (desc.set.__polkeyAuditWrapped) return;
    const origSet = desc.set;
    const origGet = desc.get;
    function wrappedSet(v) {
      try {
        const meta = describeInput(this);
        const sensitive = (this.type || '').toLowerCase() === 'password' || /pass|otp|cc|card|cvv|cvc|secret|token/i.test((this.name || '') + ' ' + (this.id || '') + ' ' + (this.autocomplete || ''));
        emit('dom.input.value_set', {
          valueLength: v == null ? 0 : String(v).length,
          valuePreview: sensitive ? '[REDACTED]' : String(v).slice(0, 64),
          sensitive,
          input: meta,
          stack: captureStack(),
        });
      } catch (_) {}
      return origSet.call(this, v);
    }
    wrappedSet.__polkeyAuditWrapped = true;
    Object.defineProperty(proto, 'value', { get: function () { return origGet.call(this); }, set: wrappedSet, configurable: true, enumerable: desc.enumerable });
    emit('dom.value_setter.wrapped', { ok: true });
  }

  function wrapEvents() {
    const origDispatch = EventTarget.prototype.dispatchEvent;
    EventTarget.prototype.dispatchEvent = function (event) {
      try {
        if (this instanceof HTMLInputElement && (event.type === 'input' || event.type === 'change' || event.type === 'keydown' || event.type === 'keyup' || event.type === 'blur')) {
          emit('dom.event.dispatched', { eventType: event.type, isTrusted: !!event.isTrusted, input: describeInput(this) });
        }
      } catch (_) {}
      return origDispatch.call(this, event);
    };
    const handler = (event) => {
      try {
        const t = event.target;
        if (t instanceof HTMLInputElement) emit('dom.event.observed', { eventType: event.type, isTrusted: !!event.isTrusted, input: describeInput(t) });
      } catch (_) {}
    };
    ['input', 'change', 'keydown', 'keyup', 'focusin', 'blur'].forEach((t) => document.addEventListener(t, handler, true));
    emit('dom.events.wrapped', { types: ['input', 'change', 'keydown', 'keyup', 'focusin', 'blur'] });
  }

  function installExtensionProbes() {
    window.addEventListener('message', (event) => {
      if (event.source !== window) return;
      const d = event.data;
      if (!d || typeof d !== 'object') return;
      if (d.polkey === 'request') emit('extension.passkey_request', { id: d.id, kind: d.kind, options: d.options, via: 'window.postMessage' });
      else if (d.polkey === 'reply') emit('extension.passkey_reply', { id: d.id, reply: d.reply });
    });
    emit('extension.probe', { polkeyPasskeysFlag: !!window.__polkeyPasskeys });
  }

  function reportAutofillState() {
    const inputs = Array.from(document.querySelectorAll('input'));
    emit('dom.inputs.snapshot', { count: inputs.length, inputs: inputs.map(describeInput) });
  }

  function install() {
    emit('hook.installed', {
      url: location.href,
      userAgent: navigator.userAgent,
      installNumber: STATE.installs,
      priorPresent: !!PRIOR,
    });
    wrapCredentials();
    if (!PRIOR) {
      wrapValueSetter();
      wrapEvents();
      installExtensionProbes();
      if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', reportAutofillState, { once: true });
      else reportAutofillState();
    } else {
      emit('hook.reinstalled', { installNumber: STATE.installs });
    }
    window.__polkeyAudit = { state: STATE, reportAutofillState, summarizePublicKeyOptions, summarizeCredential, classify };
  }

  install();
})();
