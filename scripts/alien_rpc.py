#!/usr/bin/env python3
"""Reusable port-9016 client (SRP caps=1) for the AmpliFi Alien root method.

Usage:
  SRP9016_PASSWORD=... python3 alien_rpc.py --host <ROUTER_IP> --call FwUpdate GetFwUpdateConfig '{}'
  python3 alien_rpc.py --host <ROUTER_IP> --call FwUpdate SetFwUpdateConfig '{...}'
  python3 alien_rpc.py --host <ROUTER_IP> --call Device RunIperf '{"timeout":60,"args":[...]}'

The password is read from --password, the SRP9016_PASSWORD environment
variable, or an interactive prompt.
"""
import argparse
import getpass
import json
import os
import socket
import ssl
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import srp9016 as S  # noqa: E402

IFACE_PREFIX = "com.ubnt.UnifiHome."


def iface_full(name):
    return name if name.startswith("com.") else IFACE_PREFIX + name


class AlienSession:
    def __init__(self, host, port=9016, timeout=15.0, debug=False, user="admin", caps=1):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.debug = debug
        self.user = user
        self.caps = caps
        self.seq = 1
        self.sock = None
        self.ws = None

    def connect(self, password):
        ctx = ssl._create_unverified_context()
        ctx.check_hostname = False
        raw = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock = ctx.wrap_socket(raw, server_hostname=self.host)
        self.sock.settimeout(self.timeout)
        reader, head = S.handshake(self.sock, self.host, self.port, "/", self.timeout, self.debug)
        proto = next((l.split(":", 1)[1].strip() for l in head.split("\r\n")
                      if l.lower().startswith("sec-websocket-protocol:")), None)
        print(f"[+] WS 101 (proto={proto})")
        self.ws = S.WS(reader, self.timeout, self.debug, read_only=False)

        # Unsecure.InitialSetupDone (plain text before SRP)
        self.seq += 1
        setup = self.ws.get_property(self.seq - 1, S.UNSECURE_IFACE, "InitialSetupDone")
        print(f"[+] InitialSetupDone = {setup!r}")

        # SRP step 1
        self.seq += 1
        v1 = self.ws.call(self.seq - 1, S.AUTH_IFACE, "SrpServerAuth",
                          {"user": self.user, "caps": self.caps})
        if "B" not in v1 or "s" not in v1:
            raise RuntimeError(f"unexpected SrpServerAuth/1: {v1!r}")
        server_caps = v1.get("caps", 0)
        print(f"[+] received SRP B/s (server_caps={server_caps})")

        srp = S.compute_srp(password, self.user, v1["s"], v1["B"])
        self.seq += 1
        v2 = self.ws.call(self.seq - 1, S.AUTH_IFACE, "SrpServerAuth",
                          {"A": S.b64_int(srp["A"]), "M": S.b64_int(srp["M1"])})
        if "HAMK" not in v2:
            raise RuntimeError(f"SrpServerAuth/2 without HAMK: {v2!r}")
        got = int.from_bytes(S.b64decode_any(v2["HAMK"]), "big")
        if got != srp["expected_hamk"]:
            raise RuntimeError("invalid HAMK")
        print("[+] HAMK verified")

        if server_caps == 1:
            self.ws.enable_encryption(srp["K"])
            print("[+] caps=1 SecretStream enabled")
        elif server_caps != 0:
            raise RuntimeError(f"unsupported server_caps: {server_caps}")

        # ClusterNode.SetPeerCaps (first encrypted frame when caps=1)
        self.seq += 1
        r = self.ws.call(self.seq - 1, S.CLUSTERNODE_IFACE, "SetPeerCaps", {
            "platform": "android",
            "device_model_hint": "CLI",
            "friendly_name": "srp9016",
            "protocol_version": 1,
        })
        print(f"[+] SetPeerCaps -> {json.dumps(r, ensure_ascii=False)}")

    def call(self, iface, method, value=None):
        self.seq += 1
        return self.ws.call(self.seq - 1, iface_full(iface), method,
                            {} if value is None else value)

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=os.environ.get("ROUTER_IP"),
                    help="router LAN IP (or env ROUTER_IP)")
    ap.add_argument("--port", type=int, default=9016)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--debug", action="store_true")
    ap.add_argument("--call", nargs=3, metavar=("IFACE", "METHOD", "JSON"),
                    action="append", default=[], help="RPC call; JSON may be '{}'")
    ap.add_argument("--password", default=None,
                    help="admin password (prefer env SRP9016_PASSWORD or prompt)")
    args = ap.parse_args()

    if not args.host:
        ap.error("missing --host or ROUTER_IP environment variable")
    pw = args.password or os.environ.get("SRP9016_PASSWORD")
    if not pw:
        pw = getpass.getpass("Admin password: ")

    ses = AlienSession(args.host, args.port, args.timeout, args.debug)
    try:
        ses.connect(pw)
        for iface, method, raw in args.call:
            try:
                val = json.loads(raw)
            except json.JSONDecodeError as e:
                print(f"invalid JSON for {iface}.{method}: {e}", file=sys.stderr)
                return 2
            print(f"[*] CALL {iface}.{method} {json.dumps(val, ensure_ascii=False)}")
            try:
                res = ses.call(iface, method, val)
                print("[+] RESP:", json.dumps(res, ensure_ascii=False))
            except Exception as e:  # noqa: BLE001
                print(f"[-] {iface}.{method}: {type(e).__name__}: {e}", file=sys.stderr)
        print("[+] OK")
        return 0
    finally:
        ses.close()


if __name__ == "__main__":
    sys.exit(main())
