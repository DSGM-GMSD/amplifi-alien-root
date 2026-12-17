#!/usr/bin/env python3
"""Download a backup of router partitions and volumes over SSH (after root).

WARNING: the output contains raw flash dumps (including cfg/cfg2, persist,
ART, eeprom and U-Boot). Keep it private. Never commit it to a repository.

Usage:
  ROUTER_IP=... ROUTER_PASSWORD=... python3 backup_router2.py --out ./backup
"""
import argparse
import getpass
import hashlib
import os
import sys
import time

import paramiko


def run_bytes(tr, cmd, timeout=240):
    ch = tr.open_session()
    ch.settimeout(timeout)
    ch.exec_command(cmd)
    out = bytearray()
    t0 = time.time()
    while True:
        got = False
        while ch.recv_ready():
            out += ch.recv(131072)
            got = True
        if ch.recv_stderr_ready():
            ch.recv_stderr(65536)
        if ch.exit_status_ready() and not ch.recv_ready():
            break
        if time.time() - t0 > timeout:
            raise TimeoutError(cmd)
        if not got:
            time.sleep(0.005)
    rc = ch.recv_exit_status()
    ch.close()
    return rc, bytes(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default=os.environ.get("ROUTER_IP"),
                    help="router LAN IP (or env ROUTER_IP)")
    ap.add_argument("--user", default="ubnt")
    ap.add_argument("--password", default=None,
                    help="admin password (or env ROUTER_PASSWORD, or prompt)")
    ap.add_argument("--out", default="backup", help="local output directory")
    args = ap.parse_args()
    if not args.host:
        ap.error("missing --host or ROUTER_IP environment variable")
    pw = args.password or os.environ.get("ROUTER_PASSWORD")
    if not pw:
        pw = getpass.getpass("SSH/admin password: ")

    out_dir = os.path.abspath(args.out)
    os.makedirs(out_dir, exist_ok=True)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(args.host, 22, args.user, pw, timeout=15,
                   allow_agent=False, look_for_keys=False)
    tr = client.get_transport()

    def save(name, data):
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(data)
        print(f"  {name:34s} {len(data):10d} B  sha256={hashlib.sha256(data).hexdigest()[:20]}")

    try:
        print("== persist.tgz ==")
        run_bytes(tr, "tar -czf /tmp/_bk_persist.tgz -C /tmp persist 2>/dev/null")
        _rc, data = run_bytes(tr, "cat /tmp/_bk_persist.tgz")
        save("persist.tgz", data)
        run_bytes(tr, "rm -f /tmp/_bk_persist.tgz")

        print("== raw MTD partitions ==")
        for name, idx in {
            "mtd14_uboot_env.bin": 14, "mtd15_uboot.bin": 15,
            "mtd16_uboot2.bin": 16, "mtd17_ART.bin": 17,
            "mtd18_eeprom.bin": 18, "mtd20_prst.bin": 20,
        }.items():
            _rc, data = run_bytes(tr, f"cat /dev/mtd{idx}")
            save(name, data)

        print("== UBI volumes ==")
        for name, vid in {
            "ubi0_0_kernel2.bin": 0, "ubi0_1_rootfs2.bin": 1,
            "ubi0_2_cfg.bin": 2, "ubi0_3_cfg2.bin": 3,
            "ubi0_4_kernel.bin": 4, "ubi0_5_rootfs.bin": 5,
            "ubi0_7_kernel_recovery.bin": 7, "ubi0_8_rootfs_recovery.bin": 8,
            "ubi0_9_lcm.bin": 9,
        }.items():
            _rc, data = run_bytes(tr, f"cat /dev/ubi0_{vid}")
            save(name, data)
    finally:
        client.close()
    print("BACKUP_DONE")


if __name__ == "__main__":
    sys.exit(main())
