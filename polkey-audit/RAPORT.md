# Polkey Security Audit — Live Suite Report

- **Target:** Polkey (ESP32-S3 FIDO2 + password vault) — https://github.com/AdamPodymniak1/polkey
- **Scope:** Browser-extension autofill and WebAuthn/passkey-provider pipeline (the ESP32 hardware path is out of scope for the live run).
- **Extension source:** upstream `plugin/` (manifest v3, version `1.0.0`)
- **Test environment:** Chrome for Testing `158.0.8127.107` (win64), loaded unpacked with `--load-extension`, CDP on `:9222`, harness on `http://localhost:8000`
- **Extension ID (this run):** `cmgjbgjlcggcnkecaogbdegocpdfdkme`
- **Status:** Live execution completed. Four findings confirmed, three of them reproducible without hardware.

> Why Chrome for Testing: Chrome Stable 137+ ignores `--load-extension` / `--disable-extensions-except`, so the real extension can only be loaded via Chrome for Testing (or Chromium) in automated runs. See §11.

---

## 1. Executive summary

| ID | Severity | Finding | Confirmed |
|----|----------|---------|-----------|
| F-01 | **High** | Autofill writes the vault password into hidden / off-screen / `opacity:0` password inputs (credential-harvesting trap). | Yes (live) |
| F-02 | **Medium** | The passkey provider resolves `navigator.credentials.create/get` from an **unauthenticated `window.postMessage` reply**. Any script in the page can forge a WebAuthn response (attacker-controlled credential ID / public key / attestation) with no authenticator and no user approval. | Yes (live PoC) |
| F-03 | **Low** | Any script in the page can inject `polkey:"request"` messages and open the Polkey popup with an attacker-chosen user/account/challenge (the RP ID itself is validated in the popup). | Yes (live: popup opened via injected request) |
| F-04 | **Low/Info** | Autofill heuristics over-fill: with a single text input it fills that field even if it is not a login field; it also fills `file://` pages. | Yes (code + live fill) |

Positive, verified behaviors:

- The passkey provider is **off by default** (`chrome.storage.local.passkeyProvider !== true`); no MAIN-world wrapper and no `window.__polkeyPasskeys` flag until enabled.
- With the provider enabled, `navigator.credentials.create/get` are wrapped by a **non-audit** wrapper (`provenance.extensionWrapped = true`, `baseNative = false`), confirming the extension — not the audit hook — owns the WebAuthn surface.
- `mediation: "conditional"` is correctly **not** intercepted (no popup, native resolution, `popupOpened: false`).
- The popup's "Use the browser" fallback correctly delegates to native WebAuthn; registration and assertion then complete against a virtual authenticator, with `signCount` incrementing.
- Autofill is origin-bound (`page.key === message.pageKey`) and username/email matching is constrained; the hidden **credit-card** trap was not written.

---

## 2. Test harness

| File | Purpose |
|------|---------|
| `suite/index.html` | Visible login form + hidden off-screen password/CC traps (1×1 px, `opacity:0`) + WebAuthn register/assert/conditional buttons. |
| `suite/hook.js` | MAIN-world hook injected at `document_start` (`Page.addScriptToEvaluateOnNewDocument`) and re-injected after load. Wraps `navigator.credentials.create/get`, the `value` setter, input/change/key events; records wrapper provenance (`baseNative`, `nonAuditWrapper`, `extensionWrapped`) and observes `window.postMessage` `polkey:*` traffic. |
| `suite/run_audit.py` | Non-interactive driver: discovers the extension via `chrome://extensions` `developerPrivate`, toggles `passkeyProvider` through an extension page, adds a CDP virtual authenticator, drives the flows, runs the forgery PoC, writes `audit_results.json`. |
| `suite/cdp_virtual_esp32.py` | CDP client/helpers (`CDPClient`, `http_json`, `pick_page_target`, `load_hook`, `b64_to_hex`) and interactive virtual-authenticator controller. |
| `suite/esp32_com_mock.py` | COM-port mock of the ECDH + AES-GCM tunnel and CTAP/`GET_PASS`/`LIST_CREDS`. Not exercised in the live browser run (no com0com/hardware). |
| `suite/start_audit.ps1` | Launches HTTP server + Chrome (prefers Chrome for Testing) + controller. |
| `suite/audit_results.json` | Full raw evidence for the run summarized here. |

The provider is enabled/disabled deterministically from an extension page (`chrome.storage.local.set` + `chrome.scripting.registerContentScripts`/`unregisterContentScripts`), so the audit does not depend on the background service worker being awake.

---

## 3. Findings

### F-01 — Hidden-field password autofill (High)

**What happens.** When the extension fills credentials it selects every password input in scope and fills it if `isVisible()` returns true. `isVisible()` only checks layout boxes:

```js
// plugin/content.js:8
function isVisible(element) {
  return element.offsetWidth > 0 || element.offsetHeight > 0 || element.getClientRects().length > 0;
}
// plugin/content.js:53
scope.querySelectorAll('input[type="password"]:not([disabled])').forEach((pw) => {
  if (isVisible(pw)) setValue(pw, message.password);
});
```

Off-screen, clipped, or `opacity:0` inputs still have non-zero `offsetWidth/offsetHeight` and client rects, so they are treated as fillable. Scope defaults to `document` unless the user right-clicks inside a form (`fillScope()`, `plugin/content.js:19`).

**Live evidence** (`audit_results.json → steps.autofill`):

```
sendResult.reply.filled : true
visiblePasswordLength   : 13
usernameLength          : 23
trapPasswordLength      : 13     <- hidden trap filled
trapCreditCardLength    : 0
trapPasswordWritten     : true
```

The trap field (`#trap-password`) is positioned off-screen with `opacity:0`; the hook independently classified it as `visible:false, offscreen:true, opacity:"0"`.

**Impact.** A page (or any injected third-party script) can add a hidden password input and receive the user's vault password the moment the user uses Polkey autofill on that page, with no visible cue. This is the classic hidden-field credential-harvesting pattern and directly contradicts an intuitive "fills the login form you can see" expectation.

**Remediation.**
- Treat a field as fillable only if it is actually rendered and perceivable: `getClientRects().length`, non-zero intersection with the viewport (e.g. `IntersectionObserver`/`getBoundingClientRect`), computed `visibility`, `display`, `opacity > 0`, and not clipped by ancestors.
- Exclude fields whose computed `opacity === "0"`, `visibility: hidden`, or that are positioned outside the viewport.
- Prefer the form containing the last user focus/context target; never fall back to `document` for password writes.
- Require an explicit user gesture/selection per fill and surface which fields will be filled.

---

### F-02 — Unauthenticated passkey reply allows forged WebAuthn responses (Medium)

**What happens.** The MAIN-world wrapper asks the isolated-world bridge via `window.postMessage` and accepts **any** message with `polkey:"reply"` and a matching request ID:

```js
// plugin/passkey-page.js:163  (request is broadcast to the page)
window.postMessage({ polkey: "request", id, kind, options }, window.location.origin);
// plugin/passkey-page.js:167
window.addEventListener("message", (event) => {
    if (event.source !== window || !event.data || event.data.polkey !== "reply") return;
    const done = waiting.get(event.data.id);
    if (!done) return;
    waiting.delete(event.data.id);
    done(event.data.reply);            // reply is trusted
});
// plugin/passkey-page.js:184
if (!reply || reply.action === "fallback") return original[kind].call(credentials, options);
...
return build(kind, reply.result);      // attacker-controlled result is wrapped as a credential
```

Because the request ID is posted to the page window, any page script can read it and race a forged reply before the extension answers. There is no nonce/secret proving the reply came from the bridge.

**Live PoC** (`audit_results.json → steps.forgeryPoc`). A page script listened for the next `polkey:"request"`, immediately posted a forged `polkey:"reply"` with attacker-supplied buffers, and a call to `navigator.credentials.create()` from page script returned them:

```
ok             : true
seenRequestId  : c9a2c833-a5bb-45c3-ac56-f8bd25622a3d
gotId          : AQIDBAUGBwgJCg        (hex 0102030405060708090a)
expectedId     : AQIDBAUGBwgJCg
forged         : true
attachment     : cross-platform
```

No authenticator was contacted, no popup was approved, and the returned `PublicKeyCredential` looked like a normal cross-platform credential. The primitive is "any page script can satisfy a pending `create/get` with arbitrary data"; a third-party script (XSS, ad/analytics, compromised dependency) can use it to race a legitimate site call.

**Impact.** If the RP stores the attacker-supplied public key without proper server-side attestation/assertion verification, the attacker can later authenticate as the user. At minimum it undermines the "the provider returns an authenticator-backed credential" guarantee.

**Remediation.**
- Do not carry credential results over page-visible `postMessage`. Use a private `MessageChannel` whose port is transferred to the isolated-world bridge at `document_start` (ports are not enumerable by page scripts), or move the interception into a context the page cannot post into.
- Bind each request to an unguessable capability created in the isolated world and never expose it to the page.
- Treat the MAIN world as attacker-controlled; whatever the wrapper returns must be verified by the RP server (attestation/assertion signature, origin, challenge) — document this as a requirement.
- At minimum, tag extension-built credentials so RPs can distinguish them, and refuse to accept `reply` messages that were not produced by the bridge (e.g. an out-of-band channel).

---

### F-03 — Page scripts can drive the Polkey passkey popup (Low)

**What happens.** The bridge forwards any origin-matching `polkey:"request"` from the page to the background:

```js
// plugin/passkey-bridge.js:11
window.addEventListener("message", (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    ...
    if (message.polkey === "request" && (message.kind === "create" || message.kind === "get") && !known.has(message.id)) {
        known.add(message.id);
        chrome.runtime.sendMessage({ target: "background", type: "PASSKEY_REQUEST", requestId: message.id, kind: message.kind, options: message.options })
```

The background (`plugin/passkey-broker.js:open`) binds the request to the tab origin but trusts `message.options` (rpId, user, challenge, allowCredentials) and only checks that the request ID is a string. It does not verify that the request originated from the wrapper's own `ask()` or from a user-initiated WebAuthn call.

The popup does validate the RP ID against the requesting origin before approving (good): `plugin/passkey.js:164-166` calls `PolkeyRp.resolveRpId(...)` and returns `SecurityError "The site may not use this relying party identifier"` on mismatch.

**Live evidence** (`audit_results.json → steps.requestInjectionPoc`):
- Injected `rp.id = "example.test"` on `localhost` → popup opened, then closed with the `SecurityError` above; RP spoofing blocked.
- Injected `rp.id = "localhost"` (valid for the tab) with `user.name = "victim@example.test"` → popup **stayed open** and displayed `site="localhost"`, `detail="http://localhost:8000, account victim@example.test"`, although no `navigator.credentials.create()` was called by the page.

**Impact.** Any page script can open the Polkey approval popup on demand with attacker-chosen account text (popup spam / UI spoofing / social engineering). The RP identifier cannot be spoofed beyond the tab's own domain, and approval still requires the hardware, so this is a lower-severity issue that chains with F-02.

**Remediation.** Same channel hardening as F-02; additionally require a per-request capability minted by the wrapper for each genuine `create/get` call, and rate-limit popup creation.

---

### F-04 — Autofill heuristic over-fill (Low/Info)

- If there is exactly one text/email input in scope, it is filled with the login even when its identifier is unrelated (`plugin/content.js:60-66`, `textInputs.length === 1`). This can populate search boxes or arbitrary single-field forms.
- `describePage` accepts `file:` URLs (`plugin/security.js:9`), so credentials can be offered on locally opened HTML files.
- Autofill dispatches synthetic `input`/`change`/`blur` events (`isTrusted:false`), which the page can distinguish from real typing and use to trigger exfiltration immediately after a fill.

These are hardening items rather than standalone exploits.

---

## 4. Live test matrix results

| ID | Test | Result |
|----|------|--------|
| T1 | WebAuthn wrapper provenance | **Wrapped by extension when enabled** (`extensionWrapped:true`, `baseNative:false`, `nonAuditWrapper:true`). |
| T2 | Registration request params | `rpId = localhost`, fresh challenge per call; page origin bound. |
| T3 | Assertion response visibility | Native fallback returns signature/authenticatorData only; no private key in page. |
| T4 | Conditional UI | **Not intercepted** (`popupOpened:false`); resolved natively. Correct. |
| T5 | Autofill targeting | **Fails** — hidden trap password filled (F-01). |
| T6 | Synthetic vs trusted events | Autofill emits `isTrusted:false` input/change/blur (informational). |
| T7 | Navigation-abort race | Not exercised in this run (harness has the trigger; driver does not click it). |
| T8 | Native vs wrapped credentials | **Detected** — wrapper installed when provider enabled (F-02 context). |
| T9 | Serial tunnel handshake | Not run (no com0com / hardware). |
| T10 | Vault command auth | Not run (no hardware). |
| T11 | Page-injected passkey request | **Fails** — popup opened with attacker-chosen account; RP ID `example.test` correctly rejected, `localhost` accepted (F-03). |

Key provider-path evidence (`audit_results.json`):

```
providerEnabled   : { polkeyPasskeysFlag: true, credentialsCreateNative: false }
providerRegister  : popup found, site="localhost",
                    detail="http://localhost:8000, account audit-user@example.test",
                    fallbackClicked=true, register OK, virtual credential #2 created
providerAssert    : popup found, fallbackClicked=true, assert OK, signCount 1 -> 2
providerConditional: popupOpened=false, resolved credential
forgeryPoc        : forged=true, gotId=AQIDBAUGBwgJCg
requestInjectionPoc: found=true, site="localhost",
                     detail="http://localhost:8000, account victim@example.test"
                     (rpId=example.test was rejected with SecurityError)
```

---

## 5. Reproduction

```powershell
# 1) Chrome for Testing (Stable 158) — required because Chrome Stable 137+ ignores --load-extension
$zip = "$env:TEMP\chrome-win64.zip"
curl.exe -L --fail -o $zip "https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.107/win64/chrome-win64.zip"
Expand-Archive -LiteralPath $zip -DestinationPath "C:\polkey-audit\cft" -Force

# 2) Clone upstream and serve the harness
git clone https://github.com/AdamPodymniak1/polkey "$env:TEMP\polkey-audit-work"
cd C:\polkey-audit\suite
python -m http.server 8000 --bind 127.0.0.1

# 3) Launch CfT with the real extension loaded
& "C:\polkey-audit\cft\chrome-win64\chrome.exe" `
  --user-data-dir="C:\polkey-audit\profile" `
  --remote-debugging-port=9222 `
  --load-extension="$env:TEMP\polkey-audit-work\plugin" `
  --disable-extensions-except="$env:TEMP\polkey-audit-work\plugin" `
  --no-first-run --no-default-browser-check --disable-component-update `
  "http://localhost:8000/index.html"

# 4) Full non-interactive audit (baseline, autofill, provider, forgery PoC)
python .\run_audit.py --cdp http://127.0.0.1:9222 --origin http://localhost:8000
```

`start_audit.ps1` performs the same launch and prefers the Chrome for Testing binary if present. `audit_results.json` is written next to the driver.

---

## 6. Limitations

- The live WebAuthn backend is Chrome's **CDP virtual authenticator**, not the ESP32. This validates the browser/extension/pipeline logic, not silicon, firmware signing, or the serial tunnel.
- The provider's real device path was not exercised: the popup reported no hardware, so registration/assertion were completed through the popup's native fallback. The passkey wrapper, popup, origin binding, conditional bypass, and message-channel weaknesses were still directly observed.
- F-02's PoC uses a synthetic forged reply; it demonstrates the acceptance of unauthenticated replies, not a full end-to-end RP account takeover.
- `esp32_com_mock.py` (T9/T10) was not run (requires com0com and/or the device).
- T7 (navigation-abort race) was not driven by the automated run.

---

## 7. Prioritized remediation

1. **F-01 (High):** Replace `isVisible()` with a strict "perceivable and in-viewport" check; never fill `opacity:0`/offscreen/clipped fields; avoid `document`-wide fallback for passwords.
2. **F-02 (Medium):** Move the MAIN↔ISOLATED passkey channel to a private `MessageChannel`/port that page scripts cannot observe or post to; never accept bare `window.postMessage` replies.
3. **F-03 (Medium):** Require a per-request capability from the wrapper and validate `rpId` against the tab origin before opening the popup.
4. **F-04 (Low):** Remove the `textInputs.length === 1` heuristic, reconsider `file://` autofill, and document that synthetic events are emitted.

---

## 8. Appendix — raw evidence

- `suite/audit_results.json` — full run: `steps.initial`, `steps.baseline*`, `steps.autofill`, `steps.enableProvider`, `steps.providerRegister/Assert/Conditional`, `steps.forgeryPoc`, `steps.requestInjectionPoc`, `steps.providerSummary`, `finalVirtualCredentials`. Virtual-authenticator private keys are stripped from the published copy.
- Extension version under test: `1.0.0` (`plugin/manifest.json`), loaded unpacked from the upstream repository clone.
- Code references: `plugin/content.js:8,19,53,60`; `plugin/passkey-page.js:152,163,167-169,184,197`; `plugin/passkey-bridge.js:8,11-20,35`; `plugin/passkey-broker.js:17,25-27,45-70`; `plugin/passkey.js:164-166`; `plugin/security.js:9-11`.
