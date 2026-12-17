#!/usr/bin/env python3
"""Run one command on the router over SSH as the ubnt user (uid 0 after root).

Usage:
  ROUTER_IP=... ROUTER_PASSWORD=... python3 ssh_exec.py 'id; uname -a'
  python3 ssh_exec.py --host <ROUTER_IP> --user ubnt 'id'

The password is read from --password, ROUTER_PASSWORD, or a prompt.
"""
import argparse
import getpass
import os
import sys

import paramiko


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", nargs="?", default="id; uname -a; cat /proc/uptime")
    ap.add_argument("--host", default=os.environ.get("ROUTER_IP"),
                    help="router LAN IP (or env ROUTER_IP)")
    ap.add_argument("--user", default="ubnt")
    ap.add_argument("--password", default=None,
                    help="admin password (or env ROUTER_PASSWORD, or prompt)")
    ap.add_argument("--timeout", type=float, default=20.0)
    args = ap.parse_args()
    if not args.host:
        ap.error("missing --host or ROUTER_IP environment variable")
    pw = args.password or os.environ.get("ROUTER_PASSWORD")
    if not pw:
        pw = getpass.getpass("SSH/admin password: ")

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(args.host, port=22, username=args.user, password=pw,
                   timeout=10, allow_agent=False, look_for_keys=False)
    try:
        _stdin, stdout, stderr = client.exec_command(args.command, timeout=args.timeout)
        out = stdout.read().decode("utf-8", "replace")
        err = stderr.read().decode("utf-8", "replace")
        rc = stdout.channel.recv_exit_status()
        print("RC", rc)
        print(out, end="")
        if err:
            print("STDERR:", err, file=sys.stderr)
        return rc
    finally:
        client.close()


if __name__ == "__main__":
    sys.exit(main())
