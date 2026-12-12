# -*- coding: utf-8 -*-
"""停采集器 → 重编译 collector（含最新 engine.rs feature 探测）→ 重启 → 发布 bin。"""
import subprocess, sys, os, time

PY = sys.executable
PROJ = r"F:\waf\python"

print("== 1) 停止采集器 ==")
sys.path.insert(0, PROJ)
from service import proxy_manager as pm
if pm.status().get("running"):
    pm.stop("opencode", force=True)
    print("   stopped")
else:
    print("   未运行")

time.sleep(2)

print("== 2) 重编译 collector + waf-ai-proto ==")
r = subprocess.run([r"F:\waf\proxy\build.bat", "build", "--release"],
                   capture_output=True, text=True, errors="replace", timeout=900)
print((r.stdout + r.stderr)[-800:])

print("== 3) 重启采集器 ==")
from service import proxy_manager as pm2
r = pm2.start("opencode", force=True)
print("   running:", r.get("running"), "pid:", r.get("pid"),
      "block_mode:", r.get("block_mode"))