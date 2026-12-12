#!/usr/bin/env python3
"""
Patch elish boot.img (Header v3, TWRP + Android direct boot):
- Preserves 4.19.325 kernel binary byte-for-byte untouched.
- Strips unactivated Magisk entries (.backup/*, overlay.d/*, magiskinit).
- Injects 4.19-patched ksuinit as /init (mode 0755) and kernelsu.ko as /kernelsu.ko (mode 0644).
  After loading /kernelsu.ko, ksuinit unlinks /init, symlinks /init -> /system/bin/init, and execve()s it,
  keeping both direct HyperOS 4 boot and TWRP recovery intact.
"""
import gzip, hashlib, io, os, struct, sys

def align4(n):
    return (n + 3) & ~3

def align4096(n):
    return (n + 4095) & ~4095

def parse_cpio(data):
    entries = []
    off = 0
    while off + 110 <= len(data):
        magic = data[off:off+6]
        if magic != b"070701":
            raise ValueError(f"Bad cpio magic at {hex(off)}: {magic!r}")
        fields = [int(data[off+6+i*8:off+14+i*8], 16) for i in range(13)]
        ino, mode, uid, gid, nlink, mtime, filesize, devmaj, devmin, rdevmaj, rdevmin, namesize, check = fields
        name = data[off+110:off+110+namesize-1].decode("utf-8", "surrogateescape")
        data_off = align4(off + 110 + namesize)
        content = data[data_off:data_off+filesize]
        off = align4(data_off + filesize)
        if name == "TRAILER!!!":
            break
        entries.append({
            "ino": ino, "mode": mode, "uid": uid, "gid": gid, "nlink": nlink,
            "mtime": mtime, "devmaj": devmaj, "devmin": devmin,
            "rdevmaj": rdevmaj, "rdevmin": rdevmin, "name": name, "data": content
        })
    return entries

def build_cpio(entries):
    out = bytearray()
    for e in entries:
        name_b = e["name"].encode("utf-8", "surrogateescape") + b"\x00"
        hdr = (
            b"070701"
            + f"{e['ino']:08x}{e['mode']:08x}{e['uid']:08x}{e['gid']:08x}"
              f"{e['nlink']:08x}{e['mtime']:08x}{len(e['data']):08x}"
              f"{e['devmaj']:08x}{e['devmin']:08x}{e['rdevmaj']:08x}{e['rdevmin']:08x}"
              f"{len(name_b):08x}{0:08x}".encode("ascii")
        )
        out.extend(hdr)
        out.extend(name_b)
        while len(out) % 4:
            out.append(0)
        out.extend(e["data"])
        while len(out) % 4:
            out.append(0)
    # TRAILER!!!
    tr = b"TRAILER!!!\x00"
    hdr = (
        b"070701"
        + f"{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}{0:08x}"
          f"{0:08x}{0:08x}{0:08x}{0:08x}{len(tr):08x}{0:08x}".encode("ascii")
    )
    out.extend(hdr)
    out.extend(tr)
    while len(out) % 4:
        out.append(0)
    return bytes(out)

def main():
    if len(sys.argv) != 5:
        print(f"Usage: {sys.argv[0]} <orig_boot.img> <ksuinit> <kernelsu.ko> <out_boot.img>")
        sys.exit(1)

    orig_boot, ksuinit_p, ksu_ko_p, out_boot = sys.argv[1:5]
    with open(orig_boot, "rb") as f:
        boot_data = f.read()

    if boot_data[:8] != b"ANDROID!":
        raise ValueError("Not an Android boot image")
    ksize, rsize, osv, hsz, _, _, _, _, hver = struct.unpack("<9I", boot_data[8:44])
    if hver != 3:
        raise ValueError(f"Expected boot header v3, got v{hver}")

    kernel = boot_data[4096 : 4096 + ksize]
    k_sha = hashlib.sha256(kernel).hexdigest()
    r_off = 4096 + align4096(ksize)
    ramdisk_gz = boot_data[r_off : r_off + rsize]
    cpio_raw = gzip.decompress(ramdisk_gz)
    entries = parse_cpio(cpio_raw)

    removed = []
    kept = []
    max_ino = 0
    for e in entries:
        nm = e["name"]
        max_ino = max(max_ino, e["ino"])
        if (nm == ".backup" or nm.startswith(".backup/")
                or nm == "overlay.d" or nm.startswith("overlay.d/")
                or nm == "init" or nm == "init.real" or nm == "kernelsu.ko"
                or nm == "magisk_prebuilt-timestamp"):
            removed.append(nm)
            continue
        kept.append(e)

    ksuinit_bytes = open(ksuinit_p, "rb").read()
    ksuko_bytes = open(ksu_ko_p, "rb").read()

    kept.append({
        "ino": max_ino + 1, "mode": 0o100755, "uid": 0, "gid": 0, "nlink": 1,
        "mtime": 0, "devmaj": 0, "devmin": 0, "rdevmaj": 0, "rdevmin": 0,
        "name": "init", "data": ksuinit_bytes
    })
    kept.append({
        "ino": max_ino + 2, "mode": 0o100644, "uid": 0, "gid": 0, "nlink": 1,
        "mtime": 0, "devmaj": 0, "devmin": 0, "rdevmaj": 0, "rdevmin": 0,
        "name": "kernelsu.ko", "data": ksuko_bytes
    })

    new_cpio = build_cpio(kept)
    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, compresslevel=6, mtime=0) as gz:
        gz.write(new_cpio)
    new_ramdisk_gz = buf.getvalue()

    new_hdr = bytearray(boot_data[:4096])
    struct.pack_into("<I", new_hdr, 12, len(new_ramdisk_gz))

    out_bytes = bytearray()
    out_bytes.extend(new_hdr)
    out_bytes.extend(kernel)
    out_bytes.extend(b"\x00" * (align4096(ksize) - ksize))
    out_bytes.extend(new_ramdisk_gz)
    out_bytes.extend(b"\x00" * (align4096(len(new_ramdisk_gz)) - len(new_ramdisk_gz)))

    with open(out_boot, "wb") as f:
        f.write(out_bytes)

    # Round-trip self-verification
    v_hdr = out_bytes[:4096]
    vk, vr = struct.unpack("<II", v_hdr[8:16])
    assert vk == ksize and vr == len(new_ramdisk_gz)
    v_k_sha = hashlib.sha256(out_bytes[4096:4096+vk]).hexdigest()
    assert v_k_sha == k_sha, "Kernel SHA mismatch!"
    v_entries = {e["name"]: e for e in parse_cpio(gzip.decompress(out_bytes[4096+align4096(vk):4096+align4096(vk)+vr]))}
    assert hashlib.sha256(v_entries["init"]["data"]).hexdigest() == hashlib.sha256(ksuinit_bytes).hexdigest()
    assert hashlib.sha256(v_entries["kernelsu.ko"]["data"]).hexdigest() == hashlib.sha256(ksuko_bytes).hexdigest()
    assert "system/bin/init" in v_entries and "system/bin/recovery" in v_entries
    assert not any(k.startswith(".backup") or k.startswith("overlay.d") for k in v_entries)

    print(f"Removed Magisk entries ({len(removed)}): {removed}")
    print(f"Kernel SHA256 (unchanged): {k_sha}")
    print(f"New ramdisk: {len(new_ramdisk_gz)} B (orig {rsize} B)")
    print(f"Wrote verified boot image: {out_boot} ({len(out_bytes)} B)")
    print(f"Output SHA256: {hashlib.sha256(out_bytes).hexdigest()}")

if __name__ == "__main__":
    main()
