#!/usr/bin/env python3
"""Send one DHCPREQUEST from the PC LAN socket to trigger odhcpd's leasetrigger.

Usage:
  python3 trigger_dhcp.py --router-ip <ROUTER_IP> --pc-ip <PC_IP>

The requested IP defaults to x.y.z.222 based on the router IP (last octet
replaced by 222). Use --requested-ip to override it.
"""
import argparse
import getpass
import os
import random
import socket
import struct
import sys
import time


def build_pkt(msg_type, mac, xid, req_ip, server_ip):
    p = bytearray(240)
    p[0] = 1      # BOOTREQUEST
    p[1] = 1      # Ethernet
    p[2] = 6      # MAC length
    struct.pack_into("!I", p, 4, xid)
    struct.pack_into("!H", p, 10, 0x8000)  # broadcast flag
    p[28:34] = mac
    p[236:240] = bytes([99, 130, 83, 99])  # magic cookie
    opts = bytearray([53, 1, msg_type])
    opts += bytes([50, 4]) + socket.inet_aton(req_ip)
    opts += bytes([54, 4]) + socket.inet_aton(server_ip)
    opts += bytes([55, 3, 1, 3, 6, 255])
    return bytes(p[:240]) + bytes(opts)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--router-ip", default=os.environ.get("ROUTER_IP"),
                    help="router LAN IP (or env ROUTER_IP)")
    ap.add_argument("--pc-ip", default=os.environ.get("PC_IP"),
                    help="PC LAN IP to bind the socket to (or env PC_IP)")
    ap.add_argument("--requested-ip", default=None)
    ap.add_argument("--mac", default="02:00:de:ad:be:ef",
                    help="synthetic client MAC (locally administered)")
    args = ap.parse_args()
    if not args.router_ip:
        ap.error("missing --router-ip or ROUTER_IP environment variable")
    if not args.pc_ip:
        ap.error("missing --pc-ip or PC_IP environment variable")

    router = args.router_ip
    req_ip = args.requested_ip or ".".join(router.split(".")[:3] + ["222"])
    mac = bytes(int(x, 16) for x in args.mac.split(":"))
    if len(mac) != 6:
        ap.error("--mac must have 6 hex octets")

    subnet_bcast = ".".join(router.split(".")[:3] + ["255"])
    dests = [(router, 67), (subnet_bcast, 67), ("255.255.255.255", 67)]
    for dest in dests:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            s.bind((args.pc_ip, 0))
            pkt = build_pkt(3, mac, random.getrandbits(32), req_ip, router)
            s.sendto(pkt, dest)
            print(f"[+] sent DHCPREQUEST to {dest[0]}:{dest[1]} requested={req_ip}")
        except OSError as exc:
            print(f"[!] {dest}: {exc}", file=sys.stderr)
        finally:
            s.close()
        time.sleep(0.3)
    return 0


if __name__ == "__main__":
    sys.exit(main())
