# -*- coding: utf-8 -*-
import sys, shutil, time
PROJ = r"F:\waf\python"
sys.path.insert(0, PROJ)
from service import proxy_manager as pm

if pm.status().get("running"):
    pm.stop("opencode", force=True)
    print("stopped, pid=", pm.status().get("pid"))
else:
    print("not running")
time.sleep(2)
# 复制最新 release 到 bin
src = r"E:\waf-target\release\waf-collector.exe"
dst = r"F:\waf\bin\waf-collector.exe"
shutil.copy2(src, dst)
print("copied to bin OK")
print(dst)