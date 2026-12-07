#!/usr/bin/env python3
"""
esp32_com_mock.py

Windows COM-port mock for the Polkey ESP32-S3 "vault" serial protocol.
Emulates the ECDH P-256 + AES-256-GCM handshake and responds to mock CTAP-style
and GET_PASS commands so the browser extension / host-side client can be tested
without physical hardware.

Designed for use with com0com (e.g. COM11 <-> COM10 pair).

Protocol (mock, intentionally simple & auditable):
  - Framing: one JSON object per line (UTF-8, '\n' terminated)
  - Handshake:
      Client -> {"type":"hello","clientPub":"<base64 uncompressed P-256 point>"}
      Mock   -> {"type":"hello_ack","devicePub":"<base64>","salt":"<base64>","info":"polkey-esp32-mock-v1"}
      Shared secret: ECDH P-256 -> X coordinate -> HKDF-SHA256(salt, info) -> AES-256-GCM key
  - Encrypted command (after handshake):
      Client -> {"type":"enc","nonce":"<b64>","ct":"<b64>","tag":"<b64>"}
      Mock   -> {"type":"enc","nonce":"<b64>","ct":"<b64>","tag":"<b64>"}
      Plaintext inside is JSON: {"cmd":"PING"|"GET_PASS"|"CTAP"|"LIST_CREDS","...":...}

Dependencies: pip install pyserial cryptography
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

try:
    import serial  # type: ignore
except Exception as e:
    print("[!] Missing dependency 'pyserial'. Install with: pip install pyserial", file=sys.stderr)
    print(f"[!] Import error: {e}", file=sys.stderr)
    sys.exit(2)

try:
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
except Exception as e:
    print("[!] Missing dependency 'cryptography'. Install with: pip install cryptography", file=sys.stderr)
    print(f"[!] Import error: {e}", file=sys.stderr)
    sys.exit(2)


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"))


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


@dataclass
class Session:
    private_key: ec.EllipticCurvePrivateKey
    peer_public_bytes: Optional[bytes] = None
    aes_key: Optional[bytes] = None
    salt: Optional[bytes] = None
    established: bool = False
    counter: int = 0


class PolkeyEsp32Mock:
    def __init__(self, port: str, baud: int, vault: Dict[str, Any]):
        self.port = port
        self.baud = baud
        self.vault = vault
        self.ser: Optional[serial.Serial] = None
        self.session = Session(private_key=ec.generate_private_key(ec.SECP256R1()))
        self.lock = threading.Lock()

    def open(self) -> None:
        self.ser = serial.Serial(self.port, self.baud, timeout=0.2)
        log(f"Opened {self.port} @ {self.baud}")

    def close(self) -> None:
        if self.ser:
            try:
                self.ser.close()
            except Exception:
                pass
        log("Serial closed")

    def send_obj(self, obj: Dict[str, Any]) -> None:
        assert self.ser
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        with self.lock:
            self.ser.write(line)
            self.ser.flush()
        log(f"TX: {obj.get('type', '?')} {json.dumps(obj)[:500]}")

    def send_error(self, message: str, code: str = "ERR") -> None:
        self.send_obj({"type": "error", "code": code, "message": message})

    def public_key_bytes(self) -> bytes:
        return self.session.private_key.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )

    def handle_hello(self, msg: Dict[str, Any]) -> None:
        try:
            client_pub_b64 = msg["clientPub"]
            client_pub_bytes = b64d(client_pub_b64)
            peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), client_pub_bytes)
        except Exception as e:
            self.send_error(f"bad clientPub: {e}", "BAD_HELLO")
            return

        shared = self.session.private_key.exchange(ec.ECDH(), peer_pub)
        salt = os.urandom(16)
        info = b"polkey-esp32-mock-v1"
        hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info)
        aes_key = hkdf.derive(shared)  # shared is X coordinate for ECDH on cryptography

        self.session.peer_public_bytes = client_pub_bytes
        self.session.aes_key = aes_key
        self.session.salt = salt
        self.session.established = True
        self.session.counter = 0

        log("ECDH handshake established (P-256 -> HKDF-SHA256 -> AES-256-GCM)")
        self.send_obj({
            "type": "hello_ack",
            "devicePub": b64e(self.public_key_bytes()),
            "salt": b64e(salt),
            "info": info.decode("utf-8"),
            "device": "polkey-esp32-s3-mock",
            "version": "1.0.0",
        })

    def decrypt(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        if not self.session.established or not self.session.aes_key:
            raise RuntimeError("handshake not established")
        nonce = b64d(msg["nonce"])
        ct = b64d(msg["ct"])
        tag = b64d(msg.get("tag", ""))
        aesgcm = AESGCM(self.session.aes_key)
        # AESGCM expects ct||tag
        plaintext = aesgcm.decrypt(nonce, ct + tag, None)
        return json.loads(plaintext.decode("utf-8"))

    def encrypt_response(self, obj: Dict[str, Any]) -> Dict[str, Any]:
        assert self.session.aes_key
        nonce = os.urandom(12)
        aesgcm = AESGCM(self.session.aes_key)
        pt = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        ct_with_tag = aesgcm.encrypt(nonce, pt, None)
        ct, tag = ct_with_tag[:-16], ct_with_tag[-16:]
        self.session.counter += 1
        return {"type": "enc", "nonce": b64e(nonce), "ct": b64e(ct), "tag": b64e(tag), "seq": self.session.counter}

    def handle_enc(self, msg: Dict[str, Any]) -> None:
        try:
            req = self.decrypt(msg)
        except Exception as e:
            self.send_error(f"decrypt failed: {e}", "DECRYPT_FAIL")
            return
        log(f"RX(dec): {json.dumps(req)[:800]}")
        resp = self.handle_command(req)
        self.send_obj(self.encrypt_response(resp))

    def handle_command(self, req: Dict[str, Any]) -> Dict[str, Any]:
        cmd = (req.get("cmd") or "").upper()
        if cmd == "PING":
            return {"ok": True, "cmd": "PING", "pong": True, "ts": int(time.time())}
        if cmd == "GET_STATUS":
            return {
                "ok": True,
                "cmd": "GET_STATUS",
                "device": "polkey-esp32-s3-mock",
                "handshake": self.session.established,
                "vault_entries": len(self.vault.get("passwords", [])),
                "creds_entries": len(self.vault.get("credentials", [])),
            }
        if cmd == "LIST_CREDS":
            creds = []
            for c in self.vault.get("credentials", []):
                creds.append({
                    "rpId": c.get("rpId"),
                    "credentialId": c.get("credentialId"),
                    "userName": c.get("userName"),
                })
            return {"ok": True, "cmd": "LIST_CREDS", "credentials": creds}
        if cmd == "GET_PASS":
            domain = (req.get("domain") or req.get("origin") or "").lower()
            username = req.get("username")
            matches = []
            for entry in self.vault.get("passwords", []):
                entry_domain = (entry.get("domain") or "").lower()
                if domain and domain not in entry_domain and entry_domain not in domain:
                    continue
                if username and entry.get("username") != username:
                    continue
                matches.append(entry)
            if not matches:
                return {"ok": False, "cmd": "GET_PASS", "error": "NOT_FOUND", "domain": domain}
            # Return the best match (first). In real device this would require user presence/UV.
            e = matches[0]
            return {
                "ok": True,
                "cmd": "GET_PASS",
                "domain": e.get("domain"),
                "username": e.get("username"),
                "password": e.get("password"),
                "otp": e.get("otp"),
                "requireUV": True,
                "uvSatisfied": True,
                "note": "mock response (no real hardware UV)",
            }
        if cmd == "CTAP":
            # Mock CTAP bridge. Real device would speak CTAP2; this emulates the host<->vault bridge.
            sub = (req.get("subcommand") or req.get("ctap") or "").lower()
            if sub in ("make_credential", "makecredential", "register"):
                rp_id = ((req.get("rp") or {}).get("id")) or req.get("rpId") or "localhost"
                cred_id = b64e(os.urandom(32))
                record = {
                    "rpId": rp_id,
                    "credentialId": cred_id,
                    "userName": ((req.get("user") or {}).get("name")) or req.get("userName") or "audit-user",
                    "signCount": 0,
                    "alg": -7,
                    "resident": True,
                }
                self.vault.setdefault("credentials", []).append(record)
                return {
                    "ok": True,
                    "cmd": "CTAP",
                    "subcommand": "makeCredential",
                    "credentialId": cred_id,
                    "rpId": rp_id,
                    "fmt": "packed",
                    "attestation": "none",
                    "uv": True,
                    "up": True,
                    "signCount": 0,
                    "note": "mock CTAP response; no real attestation signature generated",
                }
            if sub in ("get_assertion", "getassertion", "assert"):
                rp_id = req.get("rpId") or "localhost"
                allow = req.get("allowCredentials") or []
                candidates = [c for c in self.vault.get("credentials", []) if c.get("rpId") == rp_id]
                chosen = None
                if allow:
                    allow_ids = {a.get("id") or a.get("credentialId") for a in allow if isinstance(a, dict)}
                    for c in candidates:
                        if c.get("credentialId") in allow_ids:
                            chosen = c
                            break
                if not chosen and candidates:
                    chosen = candidates[0]
                if not chosen:
                    return {"ok": False, "cmd": "CTAP", "subcommand": "getAssertion", "error": "NO_CREDENTIALS", "rpId": rp_id}
                chosen["signCount"] = int(chosen.get("signCount", 0)) + 1
                # Mock signature/authenticatorData are placeholders (audit harness only).
                auth_data = b64e(os.urandom(37))
                sig = b64e(os.urandom(64))
                return {
                    "ok": True,
                    "cmd": "CTAP",
                    "subcommand": "getAssertion",
                    "credentialId": chosen.get("credentialId"),
                    "rpId": rp_id,
                    "userHandle": b64e(b"audit-user"),
                    "authenticatorData": auth_data,
                    "signature": sig,
                    "signCount": chosen["signCount"],
                    "uv": True,
                    "up": True,
                    "note": "mock CTAP assertion; signature/authData are placeholders, not cryptographically valid",
                }
            return {"ok": False, "cmd": "CTAP", "error": "UNKNOWN_SUBCOMMAND", "subcommand": sub}

        return {"ok": False, "cmd": cmd or None, "error": "UNKNOWN_COMMAND"}

    def serve_forever(self) -> None:
        assert self.ser
        log("Waiting for JSON lines (hello / enc / plain commands)...")
        buf = b""
        while True:
            try:
                chunk = self.ser.read(4096)
            except serial.SerialException as e:
                log(f"Serial error: {e}")
                time.sleep(1)
                continue
            if not chunk:
                continue
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line.decode("utf-8"))
                except Exception as e:
                    log(f"Bad JSON: {e} | {line[:200]!r}")
                    self.send_error("invalid json")
                    continue
                mtype = msg.get("type")
                log(f"RX: {mtype} {json.dumps(msg)[:500]}")
                if mtype == "hello":
                    self.handle_hello(msg)
                elif mtype == "enc":
                    self.handle_enc(msg)
                elif mtype == "ping":
                    self.send_obj({"type": "pong", "ts": int(time.time())})
                elif mtype == "command":
                    # Convenience: allow plaintext command envelope for local testing.
                    resp = self.handle_command(msg.get("payload") or {})
                    self.send_obj({"type": "command_response", "payload": resp})
                else:
                    # Allow raw command objects without envelope for simple testing.
                    if "cmd" in msg:
                        resp = self.handle_command(msg)
                        if self.session.established:
                            self.send_obj(self.encrypt_response(resp))
                        else:
                            self.send_obj({"type": "plain_response", "payload": resp})
                    else:
                        self.send_error(f"unknown message type: {mtype}", "UNKNOWN_TYPE")


def load_vault(path: Optional[str]) -> Dict[str, Any]:
    default = {
        "passwords": [
            {"domain": "localhost", "username": "audit-user@example.test", "password": "P@ssw0rd!audit", "otp": None},
            {"domain": "example.com", "username": "demo@example.com", "password": "DemoPassword123!", "otp": None},
        ],
        "credentials": [],
    }
    if not path:
        return default
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if "passwords" not in data:
        data["passwords"] = []
    if "credentials" not in data:
        data["credentials"] = []
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description="Polkey ESP32-S3 COM-port mock (ECDH P-256 + AES-256-GCM)")
    ap.add_argument("--port", default="COM11", help="Windows COM port to open (e.g. COM11, paired with COM10 via com0com)")
    ap.add_argument("--baud", type=int, default=115200, help="Baud rate")
    ap.add_argument("--vault", default=None, help="Optional JSON file with passwords/credentials seed data")
    ap.add_argument("--list-ports", action="store_true", help="List available serial ports and exit")
    args = ap.parse_args()

    if args.list_ports:
        try:
            from serial.tools import list_ports  # type: ignore
        except Exception as e:
            print(f"Cannot list ports: {e}")
            return 1
        for p in list_ports.comports():
            print(f"{p.device}\t{p.description}\t{p.hwid}")
        return 0

    vault = load_vault(args.vault)
    mock = PolkeyEsp32Mock(args.port, args.baud, vault)
    log("Polkey ESP32-S3 COM mock starting")
    log(f"Port={args.port} baud={args.baud} (pair with com0com, e.g. COM11<->COM10)")
    log("Protocol: JSON lines; ECDH P-256 handshake -> AES-256-GCM encrypted commands")
    log("Supported commands: PING, GET_STATUS, LIST_CREDS, GET_PASS, CTAP(makeCredential/getAssertion)")
    try:
        mock.open()
        mock.serve_forever()
    except KeyboardInterrupt:
        log("Interrupted")
    finally:
        mock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
