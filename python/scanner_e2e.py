"""扫描器规则/行为评分/白名单/热重载端到端验证（真实 waf-collector）。

用法：py -3.10 scanner_e2e.py
需要已构建 bin/waf-collector.exe（proxy/build.bat build --release）。
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
BIN = os.path.join(ROOT, "bin", "waf-collector.exe")
ART = os.path.join(HERE, "artifacts")


class Quiet(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass


class Upstream(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        if self.path.startswith("/notfound"):
            self.send_response(404)
            body = b"no"
        else:
            self.send_response(200)
            body = b"ok"
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port: int, timeout: float = 20.0) -> bool:
    t0 = time.time()
    while time.time() - t0 < timeout:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def req(port: int, path: str, ua: str, extra: str = "") -> int:
    raw = (
        f"GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: {ua}\r\n"
        f"Connection: close\r\n{extra}\r\n"
    ).encode("latin-1")
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(raw)
        data = b""
        while b"\r\n" not in data:
            c = s.recv(4096)
            if not c:
                break
            data += c
    line = data.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    try:
        return int(line.split()[1])
    except Exception:
        return 0


def main():
    if not os.path.isfile(BIN):
        raise SystemExit(f"collector not found: {BIN}")
    tmp = tempfile.mkdtemp(prefix="waf_scanner_e2e_")
    out_dir = os.path.join(tmp, "out")
    pkg_path = os.path.join(tmp, "scanner.json")
    allow_path = os.path.join(tmp, "allow.json")
    shutil.copyfile(os.path.join(ART, "scanner_fingerprint_v1.json"), pkg_path)
    with open(allow_path, "w", encoding="utf-8") as f:
        json.dump({"schema": 1, "entries": []}, f)

    up_port = free_port()
    up = Quiet(("127.0.0.1", up_port), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    port = free_port()
    proc = subprocess.Popen(
        [
            BIN,
            "--listen", f"127.0.0.1:{port}",
            "--upstream", f"127.0.0.1:{up_port}",
            "--block-mode", "enforce",
            "--artifacts", ART,
            "--out", out_dir,
            "--scanner-rules", pkg_path,
            "--scanner-allowlist", allow_path,
            "--reload-interval", "1",
            "--workers", "2",
        ],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert wait_port(port), "collector did not start"
        time.sleep(0.5)

        # 1) 强指纹直接阻断
        st = req(port, "/", "sqlmap/1.8.12")
        assert st == 403, f"strong sqlmap expected 403, got {st}"
        print("PASS strong sqlmap -> 403")

        # 2) 弱指纹单独命中不阻断
        st = req(port, "/", "Nuclei - Open-source project")
        assert st == 200, f"weak nuclei alone expected 200, got {st}"
        print("PASS weak nuclei alone -> 200")

        # 3) 弱指纹 + 行为叠加：100 次 404 同一路径（404 比例高 + 路径熵低 + 缺浏览器头）
        #    enforce 下 404 状态在响应后入窗，因此用第 101 次请求验证阻断。
        for _ in range(100):
            req(port, "/notfound", "Nuclei - Open-source project")
        st = req(port, "/notfound", "Nuclei - Open-source project")
        assert st == 403, f"weak+behavior expected 403, got {st}"
        print("PASS weak nuclei + behavior -> 403")

        # 4) 授权扫描白名单：加入 127.0.0.1 + UA sqlmap，热重载后放行但保留日志
        with open(allow_path, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "entries": [{
                "id": "auth-1", "enabled": True, "ip": "127.0.0.1",
                "ua_contains": "sqlmap", "approver": "tester",
                "reason": "authorized scan",
                "expires_at": int(time.time() * 1000) + 3600_000,
            }]}, f, ensure_ascii=False)
        ok = False
        for _ in range(15):
            time.sleep(0.4)
            st = req(port, "/", "sqlmap/1.8.12")
            if st == 200:
                ok = True
                break
        assert ok, "allowlist hot reload did not take effect"
        print("PASS allowlist hot reload -> 200")

        # 5) 过期白名单不能放行（写 expires_at=1）
        with open(allow_path, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "entries": [{
                "id": "auth-expired", "enabled": True, "ip": "127.0.0.1",
                "ua_contains": "sqlmap", "expires_at": 1,
            }]}, f, ensure_ascii=False)
        blocked = False
        for _ in range(15):
            time.sleep(0.4)
            st = req(port, "/", "sqlmap/1.8.12")
            if st == 403:
                blocked = True
                break
        assert blocked, "expired allowlist should not allow"
        print("PASS expired allowlist -> 403")

        # 6) 日志字段：等待落盘
        time.sleep(0.6)
        raws = [f for f in os.listdir(out_dir) if f.endswith(".jsonl")]
        assert raws, "no raw jsonl written"
        recs = []
        for fn in raws:
            with open(os.path.join(out_dir, fn), encoding="utf-8") as f:
                recs += [json.loads(line) for line in f if line.strip()]
        with_scan = [r for r in recs if r.get("scanner")]
        assert with_scan, "no scanner evidence in raw records"
        assert any(r["scanner"].get("whitelisted_by") == "auth-1" for r in with_scan), \
            "allowlist hit not recorded"
        h = with_scan[0]["scanner"]["hits"][0]
        for k in ("rule_id", "rule_name", "matched_field", "matched_value_masked",
                  "weight", "action", "effective_action"):
            assert k in h, f"missing scanner hit field {k}"
        assert "***" in h["matched_value_masked"], "matched value not masked"
        sig = next((r.get("scanner_signals") for r in recs if r.get("scanner_signals")), None)
        assert isinstance(sig, dict), "scanner_signals missing"
        for k in ("window_sec", "requests", "not_found_ratio", "requests_per_min",
                  "path_entropy", "distinct_paths", "missing_browser_headers",
                  "template_path_hit"):
            assert k in sig, f"missing scanner signal {k}"
        print("PASS log evidence fields + masked value + whitelist marking + signals")
        print("ALL SCANNER E2E PASS")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        up.shutdown()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
