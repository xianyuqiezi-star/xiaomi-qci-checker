#!/usr/bin/env python3
"""Modern dark desktop GUI wrapper for xiaomi-qci-checker (zero extra dependencies)."""

from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import qci_check as qc

UI_FILE = Path(__file__).resolve().parent / "ui" / "index.html"


def find_browser() -> str | None:
    for candidate in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        shutil.which("msedge"),
        shutil.which("google-chrome"),
        shutil.which("chromium"),
    ):
        if candidate and Path(candidate).is_file():
            return str(candidate)
    return None


def scan_diag_state() -> dict[str, Any]:
    ports_info = []
    matched = []
    try:
        from serial.tools import list_ports
        for p in list_ports.comports():
            desc = p.description or ""
            hwid = p.hwid or ""
            ports_info.append({"device": p.device, "desc": desc, "hwid": hwid})
            up_d, up_h = desc.upper(), hwid.upper()
            if any(vp in up_h for vp in qc.DIAG_VID_PIDS) or ("QUALCOMM" in up_d and ("DIAG" in up_d or "901D" in up_d or "9091" in up_d)):
                matched.append(p.device)
    except Exception:
        pass

    if matched:
        return {"status": "ok", "port": matched[0], "ports": ports_info, "message": ""}

    status = "no_device"
    if os.name == "nt":
        ps = (
            "Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DeviceID -match 'VID_05C6|VID_2717' } | "
            "ForEach-Object { \"$($_.ConfigManagerErrorCode)|$($_.DeviceID)\" }"
        )
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
        lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
        if any("VID_05C6&PID_901D&MI_00" in ln and ln.startswith("28|") for ln in lines):
            status = "missing_driver"
        elif any("VID_2717&PID_FF" in ln for ln in lines):
            status = "mtp_only"
    return {"status": status, "port": "", "ports": ports_info, "message": ""}


def check_env(explicit_tshark: str | None, explicit_lua: str | None) -> dict[str, Any]:
    tshark_path = ""
    tshark_label = "tshark 缺失"
    try:
        tshark_path = qc.find_tshark(explicit_tshark)
        r = subprocess.run([tshark_path, "-v"], capture_output=True, text=True, timeout=5)
        first = (r.stdout.splitlines() or ["tshark"])[0]
        parts = first.split()
        ver = next((x for x in parts if x[0].isdigit() and "." in x), "")
        tshark_label = f"tshark {ver}" if ver else "tshark 就绪"
    except SystemExit:
        pass
    except Exception:
        tshark_label = "tshark 就绪"

    lua_path = ""
    try:
        lua_path = qc.find_scat_lua(explicit_lua, allow_download=False)
    except SystemExit:
        pass

    return {
        "tshark_ok": bool(tshark_path),
        "tshark_path": tshark_path,
        "tshark_label": tshark_label,
        "lua_ok": bool(lua_path),
        "lua_path": lua_path,
    }


def serialize_report(sims: dict[str, qc.SimReport], sec_total: int, pcap_path: Path) -> dict[str, Any]:
    sim_list = []
    for dst_ip in sorted(sims):
        s = sims[dst_ip]
        op_full = s.operator_label()
        if " (" in op_full and op_full.endswith(")"):
            op_name, plmn_label = op_full.rsplit(" (", 1)
            plmn_label = plmn_label[:-1]
        else:
            op_name, plmn_label = op_full, ""
        sim_list.append({
            "radio_id": s.radio_id,
            "dst_ip": s.dst_ip,
            "operator_name": op_name,
            "plmn_label": plmn_label,
            "enc_5g": s.enc_5g,
            "ip_5g": s.ip_5g,
            "plain_frames": s.plain_frames,
            "ciphered_frames": s.ciphered_frames,
            "secure_log_nas": s.secure_log_nas,
            "rrc_qfis": sorted(s.rrc_qfis),
            "sessions": [dataclasses.asdict(sess) for sess in s.sessions],
        })
    return {
        "pcap_name": pcap_path.name,
        "secure_log_total": sec_total,
        "timestamp": dt.datetime.now().strftime("%H:%M:%S"),
        "sims": sim_list,
    }


class AppState:
    def __init__(self, explicit_tshark: str | None = None, explicit_lua: str | None = None):
        self.lock = threading.Lock()
        self.explicit_tshark = explicit_tshark
        self.explicit_lua = explicit_lua
        self.logs: list[str] = []
        self.report: dict[str, Any] | None = None
        self.capture_state = "idle"  # idle | capturing | parsing
        self.capture_port = ""
        self.capture_start = 0.0
        self.pcap_path: Path | None = None
        self.log_path: Path | None = None
        self.secure_log_count = 0
        self.proc: subprocess.Popen[str] | None = None
        self.stop_event = threading.Event()

    def log(self, msg: str) -> None:
        stamp = dt.datetime.now().strftime("%H:%M:%S")
        with self.lock:
            self.logs.append(f"[{stamp}] {msg}")
            if len(self.logs) > 200:
                self.logs = self.logs[-200:]

    def snapshot(self) -> dict[str, Any]:
        env = check_env(self.explicit_tshark, self.explicit_lua)
        diag = scan_diag_state()
        with self.lock:
            elapsed = int(time.time() - self.capture_start) if self.capture_state == "capturing" else 0
            pbytes = self.pcap_path.stat().st_size if (self.pcap_path and self.pcap_path.is_file()) else 0
            return {
                "env": env,
                "diag": diag,
                "capture": {
                    "state": self.capture_state,
                    "port": self.capture_port,
                    "elapsed_sec": elapsed,
                    "pcap_bytes": pbytes,
                    "secure_log_count": self.secure_log_count,
                },
                "report": self.report,
                "logs": list(self.logs),
            }

    def start_capture(self, port: str, no_rts_dsr: bool) -> None:
        with self.lock:
            if self.capture_state != "idle":
                raise RuntimeError("当前已在抓包或解析中")
            if not port:
                diag = scan_diag_state()
                if diag["status"] != "ok":
                    raise RuntimeError("未检测到 Qualcomm Diagnostics COM 口")
                port = diag["port"]
            ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            self.pcap_path = Path.cwd() / f"nas_capture_{ts}.pcap"
            self.log_path = self.pcap_path.with_suffix(".scat.log")
            self.capture_port = port
            self.capture_start = time.time()
            self.capture_state = "capturing"
            self.secure_log_count = 0
            self.stop_event.clear()

        self.log(f"启动抓包: scat -t qc -s {port} -F {self.pcap_path}")
        bootstrap = (
            "import signal, sys, scat.main; "
            "sig = getattr(signal, 'SIGBREAK', None); "
            "sig is not None and signal.signal(sig, lambda s, f: (scat.main.sigint_handler(s, f) "
            "if hasattr(scat.main, 'current_parser') else sys.exit(0))); "
            "scat.main.scat_main()"
        )
        cmd = [sys.executable, "-u", "-c", bootstrap, "-t", "qc", "-s", port]
        if no_rts_dsr:
            cmd += ["--no-rts", "--no-dsr"]
        cmd += ["-F", str(self.pcap_path)]
        kwargs: dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.STDOUT,
            "text": True,
            "errors": "replace",
            "bufsize": 1,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        proc = subprocess.Popen(cmd, **kwargs)
        with self.lock:
            self.proc = proc

        def reader() -> None:
            assert self.log_path is not None and proc.stdout is not None
            with self.log_path.open("w", encoding="utf-8", errors="replace") as lf:
                for line in proc.stdout:
                    lf.write(line)
                    lf.flush()
                    low = line.lower()
                    if "secure log:" in low:
                        with self.lock:
                            self.secure_log_count += 1
                    elif any(k in low for k in ("build id:", "chipset:", "retrieve id ranges", "starting diag", "initializing diag", "error", "exception", "traceback")):
                        self.log(line.strip())
            code = proc.wait()
            with self.lock:
                if self.capture_state == "capturing":
                    self.capture_state = "idle"
                    self.proc = None
            if not self.stop_event.is_set() and code not in (0, None):
                self.log(f"[!] scat 提前退出 (exit {code})，可勾选 --no-rts-dsr 或查看日志 {self.log_path}")

        threading.Thread(target=reader, daemon=True).start()

    def stop_and_parse(self) -> None:
        with self.lock:
            if self.capture_state != "capturing" or self.proc is None:
                return
            self.capture_state = "parsing"
            self.stop_event.set()
            proc = self.proc
            pcap = self.pcap_path
            logp = self.log_path

        def worker() -> None:
            try:
                self.log("正在优雅停止 scat 并刷新 .pcap 缓冲...")
                time.sleep(0.8)
                try:
                    if os.name == "nt":
                        os.kill(proc.pid, signal.CTRL_BREAK_EVENT)
                    else:
                        proc.send_signal(signal.SIGINT)
                    proc.wait(timeout=6)
                except (subprocess.TimeoutExpired, OSError):
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                if pcap and pcap.is_file() and pcap.stat().st_size > 0:
                    self.log(f"抓包完成 ({pcap.stat().st_size:,} 字节)，正在调用 tshark + scat.lua 解析...")
                    self.parse_file(pcap, logp)
                else:
                    self.log("[!] 抓包文件为空，未捕获到有效数据。")
            except SystemExit as exc:
                self.log(str(exc))
            except Exception as exc:
                self.log(f"[!] 停抓解析出错: {exc}")
            finally:
                with self.lock:
                    self.proc = None
                    self.capture_state = "idle"

        threading.Thread(target=worker, daemon=True).start()

    def parse_file(self, pcap: Path, logp: Path | None = None) -> dict[str, Any]:
        tshark = qc.find_tshark(self.explicit_tshark)
        lua = qc.find_scat_lua(self.explicit_lua, allow_download=True)
        sims, sec_total = qc.parse_pcap(str(pcap), tshark, lua, log_path=logp)
        rep = serialize_report(sims, sec_total, pcap)
        with self.lock:
            self.report = rep
        self.log(f"解析完成：{pcap.name}（识别 {len(rep['sims'])} 张卡，Secure Log {sec_total} 条）")
        return rep


def make_handler(app_state: AppState):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            return  # Keep quiet

        def _json(self, code: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def _read_body(self) -> dict[str, Any]:
            n = int(self.headers.get("Content-Length") or "0")
            if n <= 0:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                html = UI_FILE.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(html)
                return
            if path == "/api/status":
                self._json(200, app_state.snapshot())
                return
            self._json(404, {"error": "not found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            try:
                if path == "/api/start":
                    body = self._read_body()
                    app_state.start_capture(str(body.get("port") or ""), bool(body.get("no_rts_dsr")))
                    self._json(200, {"ok": True})
                    return
                if path == "/api/stop":
                    app_state.stop_and_parse()
                    self._json(200, {"ok": True})
                    return
                if path == "/api/clear-logs":
                    with app_state.lock:
                        app_state.logs.clear()
                    self._json(200, {"ok": True})
                    return
                if path == "/api/parse":
                    body = self._read_body()
                    pcap = Path(str(body.get("pcap") or ""))
                    if not pcap.is_file():
                        self._json(400, {"error": f"文件不存在: {pcap}"})
                        return
                    logp = Path(str(body["log"])) if body.get("log") else None
                    rep = app_state.parse_file(pcap, logp)
                    self._json(200, {"ok": True, "report": rep})
                    return
                if path == "/api/pick-and-parse":
                    chosen = ""
                    if os.name == "nt":
                        ps = (
                            "Add-Type -AssemblyName System.Windows.Forms; "
                            "$d = New-Object System.Windows.Forms.OpenFileDialog; "
                            "$d.Filter = 'PCAP Files (*.pcap;*.pcapng)|*.pcap;*.pcapng|All Files (*.*)|*.*'; "
                            "$d.Title = '选择抓包 PCAP 文件'; "
                            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileName }"
                        )
                        r = subprocess.run(["powershell", "-NoProfile", "-Sta", "-Command", ps], capture_output=True, text=True)
                        chosen = r.stdout.strip()
                    if not chosen:
                        self._json(200, {"ok": False})
                        return
                    pcap = Path(chosen)
                    candidate_log = pcap.with_suffix(".scat.log")
                    logp = candidate_log if candidate_log.is_file() else None
                    rep = app_state.parse_file(pcap, logp)
                    self._json(200, {"ok": True, "report": rep})
                    return
            except SystemExit as exc:
                self._json(400, {"error": str(exc)})
                return
            except Exception as exc:
                self._json(500, {"error": str(exc)})
                return
            self._json(404, {"error": "not found"})

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description="Xiaomi QCI Checker 深色桌面 GUI")
    parser.add_argument("--pcap", help="启动时自动解析指定 .pcap 文件")
    parser.add_argument("--log", help="配合 --pcap 使用的 scat 日志文件")
    parser.add_argument("--tshark", help="指定 tshark.exe 路径")
    parser.add_argument("--lua", help="指定 scat.lua 路径")
    parser.add_argument("--port", type=int, default=0, help="本地服务端口（默认自动分配）")
    parser.add_argument("--no-browser", action="store_true", help="仅启动本地服务不自动打开窗口")
    args = parser.parse_args()

    app_state = AppState(explicit_tshark=args.tshark, explicit_lua=args.lua)
    if args.pcap:
        p = Path(args.pcap)
        if p.is_file():
            logp = Path(args.log) if args.log else None
            app_state.parse_file(p, logp)
        else:
            app_state.log(f"[!] 指定的 PCAP 不存在: {p}")
    else:
        app_state.log("已就绪，等待开启抓包或选择离线 PCAP。")

    server = ThreadingHTTPServer(("127.0.0.1", args.port), make_handler(app_state))
    actual_port = server.server_address[1]
    url = f"http://127.0.0.1:{actual_port}/"
    print(f"Xiaomi QCI Checker GUI: {url}", flush=True)

    browser_proc = None
    if not args.no_browser:
        browser = find_browser()
        if browser:
            profile = Path(tempfile.gettempdir()) / "xiaomi_qci_checker_edge_profile"
            browser_proc = subprocess.Popen(
                [browser, f"--app={url}", "--window-size=1220,860", f"--user-data-dir={profile}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            # When the standalone app window closes, exit cleanly
            def watch_window() -> None:
                browser_proc.wait()
                server.shutdown()
            threading.Thread(target=watch_window, daemon=True).start()
        else:
            webbrowser.open(url)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
