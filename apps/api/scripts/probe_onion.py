import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import collectors  # noqa: E402

targets = [
    "http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion/",
]
for t in targets:
    ttype, ctx = collectors.classify_target(t)
    print("target:", t, "->", ttype)
    res = collectors.darkweb_tor_source(ctx)
    print("status:", res.status, "error:", res.error)
    for rec in res.records[:1]:
        print("final_url:", rec.get("final_url"))
        print("title:", rec.get("title"))
        print("bytes:", rec.get("bytes"))
        print("mentions:", rec.get("mentions"))
