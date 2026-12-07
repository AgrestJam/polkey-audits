# Polkey Audit Suite (Windows)

Self-contained Windows security testing harness for auditing the Polkey browser extension and WebAuthn/autofill pipeline:
- Upstream project: https://github.com/AdamPodymniak1/polkey

## Contents

- `start_audit.ps1` - launches local HTTP server, Chrome (prefers Chrome for Testing) with a dedicated profile, `--load-extension=<repo>\plugin`, remote debugging, and the CDP virtual authenticator controller.
- `run_audit.py` - non-interactive driver: discovers the extension, toggles `passkeyProvider`, runs baseline/provider WebAuthn + autofill + forgery tests, writes `audit_results.json`.
- `index.html` / `hook.js` - main-world audit harness. `hook.js` is injected via CDP `Page.addScriptToEvaluateOnNewDocument` before page scripts.
- `cdp_virtual_esp32.py` - CDP WebAuthn virtual authenticator (CTAP2/USB, resident keys, UV, largeBlob concept) + side-by-side credential comparison.
- `esp32_com_mock.py` - COM-port mock for Polkey ESP32-S3 ECDH P-256 + AES-256-GCM handshake and mock `CTAP` / `GET_PASS` commands (for use with com0com).

## Prerequisites

- Windows + **Chrome for Testing** (Chrome Stable 137+ ignores `--load-extension`/`--disable-extensions-except`). Put it at `C:\polkey-audit\cft\chrome-win64\chrome.exe` or pass `-ChromePath`.
- The upstream Polkey repo cloned; pass `-ExtensionPath <repo>\plugin` (auto-detected from `%TEMP%\polkey-audit-work\plugin` if present).
- Python 3.10+ on PATH

Download Chrome for Testing (Stable 158 example):

```powershell
$zip = "$env:TEMP\chrome-win64.zip"
curl.exe -L --fail -o $zip "https://storage.googleapis.com/chrome-for-testing-public/158.0.8127.107/win64/chrome-win64.zip"
Expand-Archive -LiteralPath $zip -DestinationPath "C:\polkey-audit\cft" -Force
```
- Python deps:

```powershell
python -m pip install -r requirements.txt
```

## Run (WebAuthn / browser harness)

```powershell
cd <this folder>
powershell -ExecutionPolicy Bypass -File .\start_audit.ps1 -ExtensionPath "<repo>\plugin"
```

Defaults:
- HTTP: `http://localhost:8000`
- Chrome profile: `C:\polkey-audit\profile`
- CDP: `http://127.0.0.1:9222`

Non-interactive audit (after Chrome + extension are running, or use `start_audit.ps1` which launches them):

```powershell
python .\run_audit.py --cdp http://127.0.0.1:9222 --origin http://localhost:8000
# -> writes audit_results.json (baseline, autofill, provider, forgery PoC)
```

Manual controller run:

```powershell
python .\cdp_virtual_esp32.py --cdp http://127.0.0.1:9222 --hook .\hook.js --origin http://localhost:8000
```

## Run (COM mock / com0com)

1. Install com0com and create a pair like `COM10 <-> COM11`.
2. Point the Polkey host/extension side at `COM10`.
3. Run the mock on the other end:

```powershell
python .\esp32_com_mock.py --port COM11 --baud 115200
```

List ports:

```powershell
python .\esp32_com_mock.py --list-ports
```

## What the harness observes

- `navigator.credentials.create/get` request options: `rpId`, `challenge`, `allowCredentials`/`excludeCredentials`, `userVerification`, mediation/conditional UI.
- Resolved credential/response buffers: `clientDataJSON`, `authenticatorData`, `signature`, `attestationObject`, `userHandle`.
- Whether `navigator.credentials.create/get` look native or wrapped.
- DOM autofill writes via `HTMLInputElement.prototype.value` setter instrumentation.
- `input`/`keydown`/`change`/`keyup`/`focusin` events (captures `isTrusted`).
- Hidden off-screen trap inputs (`password`, `cc-number`) to detect unsafe autofill.
- Navigation-abort test trigger to observe late/racy autofill writes.

## Notes / limits

- The CDP virtual authenticator is a Chrome-side CTAP2 emulator (not the real ESP32 firmware). It is useful for exercising the browser/extension pipeline and interception surface.
- The COM mock emulates the host-facing handshake/command shape for audit testing; mock CTAP assertion signatures/authData are placeholders (not cryptographically valid WebAuthn signatures).
- Run only against systems you own / are authorized to test.
