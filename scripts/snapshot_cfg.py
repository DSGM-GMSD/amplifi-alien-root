#!/usr/bin/env python3
"""Read-only dump of the UBI cfg/cfg2 volumes over SSH (after root).

It resolves /dev/ubi0_N by name from sysfs, saves raw dumps under
<out>/raw/, and writes cleaned copies without test artifacts to <out>/clean/.
It does not write anything to the router.

Usage:
  ROUTER_IP=... ROUTER_PASSWORD=... python3 snapshot_cfg.py --out ./cfg_snapshot
"""
import argparse
import getpass
import hashlib
import io
import json
import os
import sys
import tarfile
import time
import zlib

import paramiko


def run_bytes(tr, cmd, timeout=120):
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
        while ch.recv_stderr_ready():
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


def load_tar(path):
    raw = open(path, "rb").read()
    # UBI volumes can be padded after the end of the gzip stream.
    dec = zlib.decompressobj(31)
    data = dec.decompress(raw) + dec.flush()
    return tarfile.open(fileobj=io.BytesIO(data), mode="r:"), data


def sanitize_fwupdate(txt):
    """Drop test channel/URL lines that point away from the stock endpoint."""
    out = []
    changed = []
    for line in txt.splitlines(True):
        s = line.strip()
        if s.startswith("option channel ") and "beta" in s:
            changed.append(s)
            continue
        if s.startswith("option url ") and "ubnt.com" not in s:
            changed.append(s)
            continue
        out.append(line)
    return "".join(out), changed


def sanitize_dhcp(txt):
    if "evil" in txt or "dns-filter-db" in txt:
        return txt, ["leasetrigger artifact?"]
    return txt, []


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", default=os.environ.get("ROUTER_IP"),
                    help="router LAN IP (or env ROUTER_IP)")
    ap.add_argument("--user", default="ubnt")
    ap.add_argument("--password", default=None,
                    help="admin password (or env ROUTER_PASSWORD, or prompt)")
    ap.add_argument("--out", default="cfg_snapshot", help="local output directory")
    args = ap.parse_args()
    if not args.host:
        ap.error("missing --host or ROUTER_IP environment variable")
    pw = args.password or os.environ.get("ROUTER_PASSWORD")
    if not pw:
        pw = getpass.getpass("SSH/admin password: ")

    base = os.path.abspath(args.out)
    raw_dir = os.path.join(base, "raw")
    clean_dir = os.path.join(base, "clean")
    os.makedirs(raw_dir, exist_ok=True)
    os.makedirs(clean_dir, exist_ok=True)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(args.host, 22, args.user, pw, timeout=15,
                   allow_agent=False, look_for_keys=False)
    tr = client.get_transport()
    try:
        # 1. Read-only metadata.
        rc, info = run_bytes(
            tr,
            "date; cat /proc/uptime; echo ---; "
            "for d in /sys/class/ubi/ubi0_*; do n=$(cat $d/name 2>/dev/null); "
            "[ -n \"$n\" ] && echo \"$(basename $d) name=$n dev=$(cat $d/dev) "
            "data_bytes=$(cat $d/data_bytes 2>/dev/null)\"; done"
        )
        info_txt = info.decode("utf-8", "replace")
        print(info_txt)

        devmap = {}
        for line in info_txt.splitlines():
            if line.startswith("ubi0_") and "name=" in line:
                parts = dict(p.split("=", 1) for p in line.split() if "=" in p)
                parts["ubi_dev"] = line.split()[0]
                devmap[parts["name"]] = parts

        meta = {
            "taken_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "router_info": info_txt.strip(),
            "volumes": {},
        }

        # 2. Raw dump of cfg and cfg2 by volume name.
        for vol in ("cfg", "cfg2"):
            ubi_dev = devmap[vol]["ubi_dev"]
            rc, data = run_bytes(tr, f"cat /dev/{ubi_dev}")
            assert rc == 0 and len(data) == int(devmap[vol]["data_bytes"]), (rc, len(data))
            fn = os.path.join(raw_dir, f"{ubi_dev}_{vol}.bin")
            with open(fn, "wb") as f:
                f.write(data)
            sha = hashlib.sha256(data).hexdigest()
            meta["volumes"][vol] = {
                "file": os.path.relpath(fn, base),
                "bytes": len(data),
                "sha256": sha,
                "dev": devmap[vol]["dev"],
                "data_bytes": devmap[vol]["data_bytes"],
            }
            print(f"raw {vol}: {len(data)} B sha256={sha}")
    finally:
        client.close()

    with open(os.path.join(base, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    # 3. Local verification: clean copies without test artifacts.
    for vol in ("cfg", "cfg2"):
        raw_path = os.path.join(base, meta["volumes"][vol]["file"])
        t, dec = load_tar(raw_path)
        members = t.getmembers()
        print(f"{vol}: tar entries={len(members)} decompressed={len(dec)}")
        out_tar = os.path.join(clean_dir, f"{vol}_clean.tar.gz")
        changes = {}
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as to:
            for m in members:
                data = t.extractfile(m).read() if m.isfile() else b""
                if m.isfile() and m.name == "etc/config/fwupdate":
                    txt = data.decode("utf-8", "replace")
                    new, ch = sanitize_fwupdate(txt)
                    if ch:
                        changes[m.name] = ch
                    data = new.encode()
                if m.isfile() and m.name == "etc/config/dhcp":
                    txt = data.decode("utf-8", "replace")
                    new, ch = sanitize_dhcp(txt)
                    if ch:
                        changes[m.name] = ch
                    data = new.encode()
                ti = tarfile.TarInfo(m.name)
                ti.size = len(data)
                ti.mode = m.mode
                ti.mtime = m.mtime
                ti.uid = m.uid
                ti.gid = m.gid
                ti.type = m.type
                ti.linkname = m.linkname
                to.addfile(ti, io.BytesIO(data) if m.isfile() else None)
        with open(out_tar, "wb") as f:
            f.write(buf.getvalue())
        print(f"  clean -> {out_tar} ({len(buf.getvalue())} B) changes={changes}")
        meta["volumes"][vol]["clean_file"] = os.path.relpath(out_tar, base)
        meta["volumes"][vol]["clean_changes"] = changes

    with open(os.path.join(base, "meta.json"), "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)
    print("SNAPSHOT_DONE")


if __name__ == "__main__":
    sys.exit(main())
