#!/usr/bin/env python3
"""Minimal AmpliFi Alien web client: login and beta.php actions.

Usage:
  ADMIN_PASSWORD=... python3 web_client.py --host <ROUTER_IP> check
  ADMIN_PASSWORD=... python3 web_client.py --host <ROUTER_IP> restart-dhcp

The password is read from --password, ADMIN_PASSWORD, or a prompt.
The router IP is read from --host or ROUTER_IP.
"""
import argparse
import getpass
import http.client
import os
import re
import ssl
import sys
import urllib.parse

CTX = ssl._create_unverified_context()


def req(host, method, path, cookie=None, body=None, ctype=None, timeout=40):
    c = http.client.HTTPSConnection(host, 443, timeout=timeout, context=CTX)
    h = {}
    if cookie:
        h["Cookie"] = cookie
    if body is not None:
        h["Content-Type"] = ctype or "application/x-www-form-urlencoded"
        h["Content-Length"] = str(len(body))
    c.request(method, path, body=body, headers=h)
    r = c.getresponse()
    data = r.read()
    hdrs = {k.lower(): v for k, v in r.getheaders()}
    status = r.status
    c.close()
    return status, hdrs, data


def login(host, password):
    st, hd, b = req(host, "GET", "/login.php")
    m = re.search(rb'name=["\']token["\'] value=["\']([0-9a-f]+)["\']', b)
    if not m:
        raise RuntimeError(f"login: no token found (status {st}, {len(b)} bytes)")
    tok = m.group(1).decode()
    body = urllib.parse.urlencode({"password": password, "token": tok}).encode()
    st, hd, b = req(host, "POST", "/login.php", body=body)
    sc = hd.get("set-cookie", "")
    m2 = re.search(r"webui-session=([0-9a-f]+)", sc)
    if not m2:
        raise RuntimeError(f"login failed (status {st}, redirect={b[:120]!r})")
    cookie = "webui-session=" + m2.group(1)
    return cookie, tok


def page_token(host, cookie, path):
    st, hd, b = req(host, "GET", path, cookie=cookie)
    m = re.search(rb"name=['\"]token['\"] value=['\"]([0-9a-f]+)['\"]", b)
    if not m:
        m = re.search(rb"token=([0-9a-f]{16})", b)
    return st, b, (m.group(1).decode() if m else None)


def restart_dhcp(host, cookie):
    st, b, tok = page_token(host, cookie, "/beta.php")
    if st != 200:
        raise RuntimeError(f"GET /beta.php returned {st}")
    if not tok:
        raise RuntimeError("no token found on /beta.php")
    body = urllib.parse.urlencode({"token": tok, "do": "restart_dhcp"}).encode()
    st, hd, b = req(host, "POST", "/beta.php", cookie=cookie, body=body)
    print(f"[+] POST /beta.php do=restart_dhcp -> HTTP {st} ({len(b)} bytes)")
    return st == 200


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default=os.environ.get("ROUTER_IP"),
                    help="router LAN IP (or env ROUTER_IP)")
    ap.add_argument("--password", default=None,
                    help="admin password (or env ADMIN_PASSWORD, or prompt)")
    ap.add_argument("action", choices=("check", "restart-dhcp"), nargs="?", default="check")
    args = ap.parse_args()
    if not args.host:
        ap.error("missing --host or ROUTER_IP environment variable")
    pw = args.password or os.environ.get("ADMIN_PASSWORD")
    if not pw:
        pw = getpass.getpass("Admin password: ")

    cookie, tok = login(args.host, pw)
    print(f"[+] login OK (token {tok[:8]}...)")
    if args.action == "restart-dhcp":
        return 0 if restart_dhcp(args.host, cookie) else 1

    for path in ("/beta.php", "/settings.php", "/support.php"):
        st, b, pt = page_token(args.host, cookie, path)
        print(path, st, len(b), "token_in_page", bool(pt),
              "early:", b[:100].replace(b"\n", b" "))
    return 0


if __name__ == "__main__":
    sys.exit(main())
