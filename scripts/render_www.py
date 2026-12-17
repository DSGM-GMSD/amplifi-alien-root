#!/usr/bin/env python3
"""Render www/check/index.html for the local package server.

Usage:
  python3 render_www.py --pc-ip <PC_IP> --port 18080 \
      --version 9.9.9 --pkg-name pkgA.bin

The router requests /check/ and receives the JSON that points to the package.
"""
import argparse
import json
import os
import sys

PC_IP_ARG = "--pc-ip"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(PC_IP_ARG, default=os.environ.get("PC_IP"),
                    help="PC LAN IP reachable by the router (or env PC_IP)")
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--version", required=True)
    ap.add_argument("--pkg-name", required=True)
    ap.add_argument("--www-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "www"))
    args = ap.parse_args()
    if not args.pc_ip:
        ap.error("missing --pc-ip or PC_IP environment variable")
    if "/" in args.pkg_name:
        ap.error("--pkg-name must be a simple file name")
    www = os.path.abspath(args.www_dir)
    check = os.path.join(www, "check")
    os.makedirs(check, exist_ok=True)
    obj = {
        "filterdns": {
            "version": args.version,
            "file": f"http://{args.pc_ip}:{args.port}/{args.pkg_name}",
        }
    }
    path = os.path.join(check, "index.html")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(obj, separators=(",", ":")) + "\n")
    print(f"[+] wrote {path}")
    print(json.dumps(obj, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
