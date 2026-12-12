# -*- coding: utf-8 -*-
import sys
PROJ = r"F:\waf\python"
sys.path.insert(0, PROJ)
from service import proxy_manager as pm
r = pm.start("opencode", force=True)
print("running:", r.get("running"), "pid:", r.get("pid"),
      "block_mode:", r.get("block_mode"), "binary:", r.get("binary", {}).get("path") if isinstance(r.get("binary"), dict) else r.get("binary"))