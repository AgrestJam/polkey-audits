#!/usr/bin/env python3
"""
cdp_virtual_esp32.py

Windows-friendly CDP controller that:
- Connects to Chrome remote debugging (http://127.0.0.1:9222)
- Injects hook.js into every new document (Page.addScriptToEvaluateOnNewDocument)
- Enables WebAuthn domain and adds a virtual CTAP2 USB authenticator
  (resident keys, UV, largeBlob) to emulate a Polkey ESP32-S3 FIDO2 token
- Listens for Runtime.consoleAPICalled / hook messages and prints a side-by-side
  comparison of virtual-authenticator credentials vs. what the page hook observed.

Dependencies: pip install websockets
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import os
import sys
import time
import urllib.request
from typing import Any, Dict, Optional

try:
    import websockets  # type: ignore
except Exception as e:  # pragma: no cover
    print("[!] Missing dependency 'websockets'. Install with: pip install websockets", file=sys.stderr)
    print(f"[!] Import error: {e}", file=sys.stderr)
    sys.exit(2)


def b64url_to_b64(s: str) -> str:
    s = s.replace("-", "+").replace("_", "/")
    return s + ("=" * ((4 - len(s) % 4) % 4))


def b64_to_hex(b64s: Optional[str]) -> Optional[str]:
    if not b64s:
        return None
    try:
        return base64.b64decode(b64s).hex()
    except Exception:
        return None


def maybe_decode_b64_payload(obj: Any) -> Any:
    # hook.js emits {type:'ArrayBuffer', b64:'...'} for buffers
    if isinstance(obj, dict):
        if obj.get("type") in ("ArrayBuffer", "ArrayBufferView") and "b64" in obj:
            raw = base64.b64decode(obj["b64"])
            return {
                "type": obj.get("type"),
                "byteLength": obj.get("byteLength", len(raw)),
                "b64": obj.get("b64"),
                "hex": raw.hex(),
            }
        return {k: maybe_decode_b64_payload(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [maybe_decode_b64_payload(v) for v in obj]
    return obj


class CDPClient:
    def __init__(self, ws_url: str):
        self.ws_url = ws_url
        self.ws = None
        self._id = 0
        self._pending: Dict[int, asyncio.Future] = {}
        self._recv_task: Optional[asyncio.Task] = None

    async def connect(self) -> None:
        self.ws = await websockets.connect(self.ws_url, max_size=16 * 1024 * 1024)
        self._recv_task = asyncio.create_task(self._recv_loop())

    async def close(self) -> None:
        if self._recv_task:
            self._recv_task.cancel()
        if self.ws:
            await self.ws.close()

    async def _recv_loop(self) -> None:
        assert self.ws
        async for raw in self.ws:
            msg = json.loads(raw)
            if "id" in msg and msg["id"] in self._pending:
                fut = self._pending.pop(msg["id"])
                if not fut.done():
                    fut.set_result(msg)
            else:
                await self.on_event(msg)

    async def on_event(self, msg: Dict[str, Any]) -> None:
        # overridden by subclass/assignment
        pass

    async def send(self, method: str, params: Optional[Dict[str, Any]] = None, session_id: Optional[str] = None) -> Dict[str, Any]:
        assert self.ws
        self._id += 1
        req: Dict[str, Any] = {"id": self._id, "method": method, "params": params or {}}
        if session_id:
            req["sessionId"] = session_id
        fut = asyncio.get_running_loop().create_future()
        self._pending[self._id] = fut
        await self.ws.send(json.dumps(req))
        resp = await fut
        if "error" in resp:
            raise RuntimeError(f"CDP {method} error: {resp['error']}")
        return resp.get("result", {})


def http_json(url: str) -> Any:
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read().decode("utf-8"))


def pick_page_target(cdp_base: str, preferred_origin: Optional[str] = None) -> Dict[str, Any]:
    version = http_json(cdp_base.rstrip("/") + "/json/version")
    targets = http_json(cdp_base.rstrip("/") + "/json/list")
    pages = [t for t in targets if t.get("type") == "page"]
    if not pages:
        raise RuntimeError("No page targets found. Is Chrome running with --remote-debugging-port?")
    if preferred_origin:
        for p in pages:
            if (p.get("url") or "").startswith(preferred_origin):
                p["_browserVersion"] = version
                return p
    # prefer non-devtools pages
    for p in pages:
        url = p.get("url") or ""
        if not url.startswith("devtools://") and not url.startswith("chrome://"):
            p["_browserVersion"] = version
            return p
    pages[0]["_browserVersion"] = version
    return pages[0]


def load_hook(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def fmt_cred_row(c: Dict[str, Any]) -> str:
    cid = c.get("credentialId")
    cid_hex = b64_to_hex(cid) if cid else None
    return (
        f"  - credentialId(b64)={cid}"
        f"\n    credentialId(hex)={cid_hex}"
        f"\n    isResidentCredential={c.get('isResidentCredential')}"
        f"\n    rpId={c.get('rpId')} userHandle={c.get('userHandle')}"
        f"\n    signCount={c.get('signCount')} privateKey(set)={bool(c.get('privateKey'))}"
        f"\n    largeBlob={c.get('largeBlob')}"
    )


def extract_hook_webauthn_summary(event_detail: Dict[str, Any]) -> Dict[str, Any]:
    # Try to pull the fields that matter for comparison.
    detail = maybe_decode_b64_payload(event_detail)
    out: Dict[str, Any] = {}
    cred = (detail.get("credential") or {}) if isinstance(detail, dict) else {}
    resp = (cred.get("response") or {}) if isinstance(cred, dict) else {}
    out["credentialId"] = cred.get("id")
    out["rawId"] = cred.get("rawId")
    out["clientDataJSON"] = resp.get("clientDataJSON")
    out["authenticatorData"] = resp.get("authenticatorData")
    out["signature"] = resp.get("signature")
    out["userHandle"] = resp.get("userHandle")
    out["attestationObject"] = resp.get("attestationObject")
    out["rpId"] = (detail.get("options") or {}).get("rpId") if isinstance(detail.get("options"), dict) else None
    out["allowCredentials"] = (detail.get("options") or {}).get("allowCredentials") if isinstance(detail.get("options"), dict) else None
    out["challenge"] = (detail.get("options") or {}).get("challenge") if isinstance(detail.get("options"), dict) else None
    return out


async def main() -> int:
    ap = argparse.ArgumentParser(description="CDP virtual ESP32-S3 FIDO2 authenticator controller")
    ap.add_argument("--cdp", default="http://127.0.0.1:9222", help="Chrome remote debugging base URL")
    ap.add_argument("--hook", default=os.path.join(os.path.dirname(__file__), "hook.js"), help="Path to hook.js")
    ap.add_argument("--origin", default="http://localhost:8000", help="Preferred page origin to attach to")
    ap.add_argument("--rp-id", default=None, help="RP ID to query credentials for (default: hostname from --origin)")
    ap.add_argument("--no-inject", action="store_true", help="Do not inject hook.js (only manage virtual authenticator)")
    args = ap.parse_args()

    rp_id = args.rp_id
    if not rp_id:
        # crude parse: http://localhost:8000 -> localhost
        try:
            from urllib.parse import urlparse
            rp_id = urlparse(args.origin).hostname or "localhost"
        except Exception:
            rp_id = "localhost"

    hook_source = "" if args.no_inject else load_hook(args.hook)
    target = pick_page_target(args.cdp, preferred_origin=args.origin)
    ws_url = target.get("webSocketDebuggerUrl")
    if not ws_url:
        # fallback to browser websocket
        version = http_json(args.cdp.rstrip("/") + "/json/version")
        ws_url = version["webSocketDebuggerUrl"]

    print("=== Polkey CDP Virtual ESP32-S3 Audit Controller ===")
    print(f"[*] CDP: {args.cdp}")
    print(f"[*] Target: {target.get('title')} | {target.get('url')}")
    print(f"[*] RP ID (for credential queries): {rp_id}")
    print(f"[*] Hook: {args.hook} ({'disabled' if args.no_inject else 'enabled'})")

    cdp = CDPClient(ws_url)
    state: Dict[str, Any] = {
        "authenticatorId": None,
        "last_hook_webauthn": None,
        "last_hook_kind": None,
    }

    async def on_event(msg: Dict[str, Any]) -> None:
        method = msg.get("method")
        params = msg.get("params", {})
        if method == "Runtime.consoleAPICalled":
            args_list = params.get("args", [])
            vals = []
            for a in args_list:
                if "value" in a:
                    vals.append(a["value"])
                elif "description" in a:
                    vals.append(a["description"])
                else:
                    vals.append(a.get("type"))
            # hook.js logs: console.log('[POLKEY-AUDIT]', kind, detail)
            if len(vals) >= 2 and vals[0] == "[POLKEY-AUDIT]":
                kind = vals[1]
                detail = vals[2] if len(vals) > 2 else None
                # console arg may be object preview; also listen for window.postMessage via binding? Not needed.
                print(f"\n[HOOK] {kind}")
                if isinstance(detail, str):
                    # sometimes object stringified by console; try JSON
                    try:
                        detail_obj = json.loads(detail)
                    except Exception:
                        detail_obj = {"raw": detail}
                else:
                    detail_obj = detail
                if isinstance(detail_obj, dict):
                    print(json.dumps(maybe_decode_b64_payload(detail_obj), indent=2)[:8000])
                else:
                    print(f"  {detail_obj}")

                if kind in ("webauthn.create.response", "webauthn.get.response", "webauthn.get.request", "webauthn.create.request"):
                    state["last_hook_webauthn"] = detail_obj if isinstance(detail_obj, dict) else {"raw": detail_obj}
                    state["last_hook_kind"] = kind
                    if kind.endswith(".response"):
                        await compare_state("after " + kind)
            return

        if method == "WebAuthn.credentialAdded":
            print(f"\n[CDP] WebAuthn.credentialAdded authenticatorId={params.get('authenticatorId')}")
            await compare_state("credentialAdded event")
        elif method == "WebAuthn.credentialAsserted":
            print(f"\n[CDP] WebAuthn.credentialAsserted authenticatorId={params.get('authenticatorId')} credential={params.get('credential')}")
            await compare_state("credentialAsserted event")
        elif method in ("Page.loadEventFired", "Page.frameNavigated"):
            # lightweight marker
            if method == "Page.loadEventFired":
                print("\n[CDP] Page.loadEventFired")

    cdp.on_event = on_event  # type: ignore

    async def compare_state(reason: str) -> None:
        auth_id = state.get("authenticatorId")
        print(f"\n{'='*72}")
        print(f"SIDE-BY-SIDE COMPARISON ({reason})")
        print(f"{'='*72}")
        # Authenticator side
        print("[AUTHENTICATOR / CDP WebAuthn.getCredentials]")
        if not auth_id:
            print("  (no virtual authenticator)")
        else:
            try:
                res = await cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth_id})
                creds = res.get("credentials", [])
                if not creds:
                    print("  (no credentials stored)")
                for c in creds:
                    print(fmt_cred_row(c))
            except Exception as e:
                print(f"  error querying credentials: {e}")

        # Page/hook side
        print("[PAGE HOOK / navigator.credentials interception]")
        hook_detail = state.get("last_hook_webauthn")
        hook_kind = state.get("last_hook_kind")
        if not hook_detail:
            print("  (no WebAuthn hook event captured yet)")
        else:
            print(f"  last hook event: {hook_kind}")
            summary = extract_hook_webauthn_summary(hook_detail) if isinstance(hook_detail, dict) else {"raw": hook_detail}
            for k, v in summary.items():
                if v is None:
                    continue
                if isinstance(v, dict) and "hex" in v:
                    print(f"  {k}: type={v.get('type')} byteLength={v.get('byteLength')} hex={v.get('hex')[:96]}{'...' if len(v.get('hex',''))>96 else ''}")
                elif isinstance(v, (dict, list)):
                    s = json.dumps(v)
                    print(f"  {k}: {s[:500]}{'...' if len(s)>500 else ''}")
                else:
                    print(f"  {k}: {v}")

        # Comparison notes
        print("[COMPARISON NOTES]")
        try:
            auth_creds = []
            if auth_id:
                res = await cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth_id})
                auth_creds = res.get("credentials", [])
            hook_summary = extract_hook_webauthn_summary(hook_detail) if isinstance(hook_detail, dict) else {}
            hook_raw_id = None
            if isinstance(hook_summary.get("rawId"), dict):
                hook_raw_id = hook_summary["rawId"].get("b64")
            elif isinstance(hook_summary.get("credentialId"), str):
                # credentialId is base64url string in many cases; rawId is more reliable
                hook_raw_id = None
            auth_ids = [c.get("credentialId") for c in auth_creds]
            if hook_raw_id:
                match = hook_raw_id in auth_ids
                print(f"  hook.rawId present in authenticator credentials: {match}")
            else:
                print("  hook.rawId not available for direct ID match (see hex above)")
            print(f"  authenticator credential count: {len(auth_creds)}")
            if hook_summary.get("signature"):
                print("  hook observed assertion signature: YES (page JS could see signature)")
            if hook_summary.get("attestationObject"):
                print("  hook observed attestationObject: YES")
            if hook_summary.get("clientDataJSON"):
                print("  hook observed clientDataJSON: YES")
        except Exception as e:
            print(f"  comparison error: {e}")
        print(f"{'='*72}\n")

    await cdp.connect()
    try:
        await cdp.send("Runtime.enable")
        await cdp.send("Page.enable")
        if not args.no_inject:
            await cdp.send("Page.addScriptToEvaluateOnNewDocument", {"source": hook_source})
            print("[*] Injected hook.js via Page.addScriptToEvaluateOnNewDocument")
        await cdp.send("WebAuthn.enable", {"enableUI": False})
        print("[*] WebAuthn domain enabled")

        # Remove any existing virtual authenticators we can? (not enumerable via CDP; just add ours)
        add_res = await cdp.send("WebAuthn.addVirtualAuthenticator", {
            "options": {
                "protocol": "ctap2",
                "transport": "usb",
                "hasResidentKey": True,
                "hasUserVerification": True,
                "isUserVerified": True,
                "automaticPresenceSimulation": True,
                "isUserConsenting": True,
                "defaultBackupEligibility": True,
                "defaultBackupState": True,
            }
        })
        auth_id = add_res.get("authenticatorId")
        state["authenticatorId"] = auth_id
        print(f"[*] Virtual authenticator added: {auth_id}")
        print("[*] Options: ctap2/usb, residentKey=True, UV=True, autoPresence=True, backupEligible=True")

        # Try to enable largeBlob support if the Chrome version supports it via command param.
        # CDP spec varies; safest is to report capability via getCredentials later and note.
        print("[*] largeBlob: requested conceptually (CTAP2 authenticator); Chrome CDP virtual authenticator")
        print("    may not expose largeBlob extension storage. Script will still report observed behavior.")

        # Best-effort: enable credentialAdded/asserted events are sent by domain automatically after enable in modern Chrome.
        await compare_state("initial state")

        print("[*] Ready. Interact with the page (Register/Assert/Conditional UI). Ctrl+C to exit.")
        while True:
            await asyncio.sleep(3600)
    except asyncio.CancelledError:
        pass
    except KeyboardInterrupt:
        pass
    finally:
        auth_id = state.get("authenticatorId")
        if auth_id:
            try:
                await cdp.send("WebAuthn.removeVirtualAuthenticator", {"authenticatorId": auth_id})
                print(f"[*] Removed virtual authenticator {auth_id}")
            except Exception:
                pass
        try:
            await cdp.send("WebAuthn.disable")
        except Exception:
            pass
        await cdp.close()
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(asyncio.run(main()))
    except KeyboardInterrupt:
        raise SystemExit(0)
