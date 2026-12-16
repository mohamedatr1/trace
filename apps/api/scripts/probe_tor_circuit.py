import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import collectors  # noqa: E402

for attempt in range(6):
    collectors._EGRESS_CACHE.update({"at": 0.0, "data": None})
    data = collectors.check_egress(force=True)
    print(f"attempt {attempt + 1}: direct={data['clearnet']['exit_ip']} "
          f"tor_reachable={data['tor']['reachable']} tor_ip={data['tor']['exit_ip']} "
          f"is_tor={data['tor']['is_tor']} tor_err={data['tor']['error']}")
    if data["tor"]["reachable"] and data["tor"]["is_tor"]:
        break
    time.sleep(10)
