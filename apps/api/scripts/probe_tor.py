import re
import httpx

for base in [
    "https://archive.torproject.org/tor-package/release/",
    "https://archive.torproject.org/tor-package/release/windows-x86_64/",
]:
    try:
        r = httpx.get(base, timeout=30, follow_redirects=True)
        print(base, r.status_code, len(r.text))
        hubs = sorted(set(re.findall(r'href="([^"]*(?:win|expert)[^"]*)"', r.text)))
        for h in hubs[:20]:
            print(" ", h)
    except Exception as e:
        print(base, "ERR", str(e)[:160])
