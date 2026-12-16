"""Download the newest official Tor expert bundle (Windows x64) from
archive.torproject.org and extract tor.exe into apps/api/tools/tor/.
Idempotent: skips if tools/tor/tor.exe already exists.
"""
import hashlib
import io
import re
import tarfile
import zipfile
from pathlib import Path

import httpx

BASE = "https://archive.torproject.org/tor-package-archive/torbrowser/"
OUT = Path(__file__).resolve().parent.parent / "tools" / "tor"


def main():
    exe = OUT / "tor.exe"
    if exe.exists():
        print(f"already present: {exe} ({exe.stat().st_size} bytes)")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    r = httpx.get(BASE, timeout=60, follow_redirects=True)
    r.raise_for_status()
    versions = sorted(set(re.findall(r'href="([0-9]+\.[0-9]+(?:\.[0-9]+)?)/"', r.text)),
                      key=lambda v: [int(x) for x in v.split(".")], reverse=True)
    print("versions (newest first):", versions[:5])
    last_err = None
    for ver in versions[:6]:
        idx = httpx.get(BASE + ver + "/", timeout=60, follow_redirects=True)
        if idx.status_code != 200:
            continue
        links = sorted(set(re.findall(r'href="([^"]+)"', idx.text)))
        cands = [h for h in links
                 if "expert-bundle" in h.lower() and "x86_64" in h.lower()
                 and "windows" in h.lower()
                 and (h.lower().endswith(".tar.gz") or h.lower().endswith(".zip"))
                 and not h.lower().endswith((".asc", ".sha256sums"))]
        if not cands:
            continue
        name = cands[0]
        url = BASE + ver + "/" + name
        print(f"downloading {url}")
        resp = httpx.get(url, timeout=300, follow_redirects=True)
        resp.raise_for_status()
        data = resp.content
        print(f"size={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
        extracted = []
        if name.lower().endswith(".zip"):
            zf = zipfile.ZipFile(io.BytesIO(data))
            for member in zf.namelist():
                base = Path(member).name
                if base in ("tor.exe", "geoip", "geoip6") and member.lower().endswith(base.lower()):
                    (OUT / base).write_bytes(zf.read(member))
                    extracted.append(base)
        else:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
            for member in tf.getmembers():
                base = Path(member.name).name
                if base in ("tor.exe", "geoip", "geoip6") and member.isfile():
                    f = tf.extractfile(member)
                    if f:
                        (OUT / base).write_bytes(f.read())
                        extracted.append(base)
        print("extracted:", extracted)
        if exe.exists():
            print(f"OK tor.exe ready: {exe} ({exe.stat().st_size} bytes) version-dir={ver}")
            return
        last_err = f"bundle {name} contained no tor.exe"
    raise SystemExit(f"FAILED to obtain tor.exe: {last_err}")


if __name__ == "__main__":
    main()
