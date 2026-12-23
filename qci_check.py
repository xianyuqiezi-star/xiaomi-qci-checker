#!/usr/bin/env python3
"""One-click Qualcomm Diag NAS/QoS (DNN, 5QI, QCI, AMBR) checker for Xiaomi/HyperOS."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

DIAG_VID_PIDS = {
    "05C6:901D",
    "05C6:9091",
    "05C6:9025",
    "05C6:901F",
    "05C6:9022",
    "05C6:90DB",
}

CHINA_MNC_NAMES = {
    "00": "中国移动", "02": "中国移动", "04": "中国移动", "07": "中国移动", "08": "中国移动",
    "01": "中国联通", "06": "中国联通", "09": "中国联通",
    "03": "中国电信", "05": "中国电信", "11": "中国电信",
    "15": "中国广电",
}

ENC_ALGOS_5G = {
    "0": "5G-EA0 (空加密/明文)",
    "1": "128-5G-EA1 (SNOW 3G)",
    "2": "128-5G-EA2 (AES)",
    "3": "128-5G-EA3 (ZUC)",
}

IP_ALGOS_5G = {
    "0": "5G-IA0",
    "1": "128-5G-IA1",
    "2": "128-5G-IA2",
    "3": "128-5G-IA3",
}


@dataclass
class QosSession:
    rat: str  # "5G SA" or "4G LTE"
    frame: int
    pdu_id: str = "?"
    dnn: str = "?"
    pdu_type: str = "?"
    sst: str = ""
    five_qi: str = ""
    qci: str = ""
    qfi: str = ""
    ebi: str = ""
    session_ambr_dl: str = ""
    session_ambr_ul: str = ""
    apn_ambr_dl: str = ""
    apn_ambr_ul: str = ""


@dataclass
class SimReport:
    radio_id: int
    dst_ip: str
    plmns: set[str] = field(default_factory=set)
    enc_5g: list[str] = field(default_factory=list)
    ip_5g: list[str] = field(default_factory=list)
    plain_frames: int = 0
    ciphered_frames: int = 0
    secure_log_nas: int = 0
    rrc_qfis: set[str] = field(default_factory=set)
    sessions: list[QosSession] = field(default_factory=list)

    def operator_label(self) -> str:
        labels = set()
        for plmn in sorted(self.plmns):
            mcc, _, mnc = plmn.partition("-")
            mnc2 = mnc[-2:] if len(mnc) == 3 and mnc.startswith("0") else mnc
            if mcc == "460" and mnc2 in CHINA_MNC_NAMES:
                labels.add(f"{CHINA_MNC_NAMES[mnc2]} ({plmn})")
            else:
                labels.add(f"PLMN {plmn}")
        return " / ".join(sorted(labels)) if labels else "未知运营商"


def find_tshark(explicit: str | None) -> str:
    if explicit:
        if Path(explicit).is_file():
            return explicit
        raise SystemExit(f"[!] 指定的 tshark 不存在: {explicit}")
    found = shutil.which("tshark")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ):
        if Path(candidate).is_file():
            return candidate
    raise SystemExit("[!] 未找到 tshark，请安装 Wireshark 或通过 --tshark 指定路径。")


def find_scat_lua(explicit: str | None, allow_download: bool) -> str:
    if explicit:
        if Path(explicit).is_file():
            return explicit
        raise SystemExit(f"[!] 指定的 scat.lua 不存在: {explicit}")
    script_dir = Path(__file__).resolve().parent
    cache_path = Path.home() / ".cache" / "xiaomi-qci-checker" / "scat.lua"
    for candidate in (script_dir / "wireshark" / "scat.lua", script_dir / "scat.lua", cache_path):
        if candidate.is_file():
            return str(candidate)
    if not allow_download:
        raise SystemExit("[!] 未找到 scat.lua（5G NR GSMTAPv3 解析必需），请加 --lua 指定或去掉 --no-download-lua。")

    try:
        import importlib.metadata
        ver = importlib.metadata.version("signalcat")
    except Exception:
        ver = "2.1.2"
    urls = [
        f"https://raw.githubusercontent.com/fgsect/scat/v{ver}/wireshark/scat.lua",
        "https://raw.githubusercontent.com/fgsect/scat/master/wireshark/scat.lua",
    ]
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    last_err = None
    for url in urls:
        try:
            print(f"[*] 正在下载 scat.lua: {url}")
            urllib.request.urlretrieve(url, cache_path)
            return str(cache_path)
        except Exception as exc:
            last_err = exc
    raise SystemExit(f"[!] 下载 scat.lua 失败 ({last_err})，请手动从 fgsect/scat 仓库获取并通过 --lua 指定。")


def diagnose_missing_diag_port() -> str:
    hints = ["[!] 未检测到 Qualcomm Diagnostics COM 口。"]
    if os.name == "nt":
        ps = (
            "Get-CimInstance Win32_PnPEntity -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DeviceID -match 'VID_05C6|VID_2717' } | "
            "ForEach-Object { \"$($_.Name)|$($_.ConfigManagerErrorCode)|$($_.Service)|$($_.DeviceID)\" }"
        )
        r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True)
        lines = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
        has_05c6_no_drv = any("VID_05C6&PID_901D&MI_00" in ln and "|28|" in ln for ln in lines)
        has_2717 = any("VID_2717&PID_FF" in ln for ln in lines)
        if has_05c6_no_drv:
            hints += [
                "    检测到 USB\\VID_05C6&PID_901D&MI_00 已枚举，但错误代码为 28（未安装高通驱动）。",
                "    解决办法：从 Microsoft Update Catalog 下载 WHQL 签名的",
                "      'Qualcomm Incorporated - Ports - 2.1.2.2' (x64 .cab)，",
                "      解压后在管理员 PowerShell 运行：pnputil /add-driver qcser.inf /install",
            ]
        elif has_2717:
            hints += [
                "    检测到小米手机仍在普通 MTP/ADB 模式（VID_2717），未开启 Diag 接口。",
                "    注意：HyperOS 正式版已删除 init.qcom.usb.rc 的 diag 配置段，setprop sys.usb.config diag,adb 无效。",
                "    解决办法：用 root 在手机端运行 phone/diag-on.sh（手动挂 configfs ffs.diag，05C6:901D）。",
            ]
        else:
            hints += [
                "    未检测到小米手机（VID_2717 或 VID_05C6）。请确认数据线已连接并运行 phone/diag-on.sh。",
            ]
    else:
        hints += ["    请确认已用 root 运行 phone/diag-on.sh 且系统枚举出了 /dev/ttyUSB* / Diag 口，或用 --port 手动指定。"]
    return "\n".join(hints)


def find_diag_port(explicit: str | None) -> str:
    if explicit:
        return explicit
    try:
        from serial.tools import list_ports
    except ImportError:
        raise SystemExit("[!] 缺少 pyserial，请先运行: pip install signalcat")

    ports = list(list_ports.comports())
    candidates = []
    for p in ports:
        desc = (p.description or "").upper()
        hwid = (p.hwid or "").upper()
        if any(vp in hwid for vp in DIAG_VID_PIDS) or ("QUALCOMM" in desc and ("DIAG" in desc or "901D" in desc or "9091" in desc)):
            candidates.append(p)
    if len(candidates) == 1:
        print(f"[*] 自动识别 Diagnostics 口: {candidates[0].device} ({candidates[0].description})")
        return candidates[0].device
    if len(candidates) > 1:
        choices = ", ".join(f"{p.device} ({p.description})" for p in candidates)
        raise SystemExit(f"[!] 发现多个疑似 Diagnostics 口：{choices}，请用 --port 指定。")
    raise SystemExit(diagnose_missing_diag_port())


def run_capture(port: str, pcap_path: Path, log_path: Path, no_rts_dsr: bool) -> None:
    try:
        import scat.main  # noqa: F401
    except ImportError:
        raise SystemExit("[!] 未安装 SCAT。注意 PyPI 包名是 signalcat 而非 scat，请运行: pip install signalcat")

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
    cmd += ["-F", str(pcap_path)]

    print(f"[*] 启动抓包: scat -t qc -s {port}{' --no-rts --no-dsr' if no_rts_dsr else ''} -F {pcap_path}")
    kwargs = {"stdout": subprocess.PIPE, "stderr": subprocess.STDOUT, "text": True, "errors": "replace", "bufsize": 1}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    ready = threading.Event()
    log_fp = log_path.open("w", encoding="utf-8", errors="replace")
    proc = subprocess.Popen(cmd, **kwargs)

    def pump() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            log_fp.write(line)
            log_fp.flush()
            low = line.lower()
            if "build id:" in low or "retrieve id ranges" in low or "starting diag" in low:
                if not ready.is_set():
                    print(f"    {line.strip()}")
                    ready.set()
            elif "error" in low or "exception" in low or "traceback" in low:
                print(f"    [scat] {line.strip()}")

    reader = threading.Thread(target=pump, daemon=True)
    reader.start()

    # Wait briefly for modem handshake
    deadline = time.time() + 12
    while time.time() < deadline:
        if proc.poll() is not None:
            reader.join(timeout=2)
            log_fp.close()
            raise SystemExit(f"[!] scat 启动失败 (exit {proc.returncode})，详情见日志: {log_path}")
        if ready.is_set():
            break
        time.sleep(0.2)

    if not ready.is_set():
        print("[!] 12s 内未看到基带握手日志，若稍后无数据可加 --no-rts-dsr 重试。")

    try:
        input("\n>>> 抓包进行中！请在手机上：\n    1) 打开飞行模式，等待约 5 秒\n    2) 关闭飞行模式，等待双卡均恢复信号（如测电信请先将默认数据切到电信）\n    3) 按 Enter 键停抓并解析...\n")
    except KeyboardInterrupt:
        print("\n[*] 收到中断，正在停抓...")

    # Let trailing NAS packets land before stopping
    time.sleep(1.0)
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
            proc.wait(timeout=2)
    reader.join(timeout=2)
    log_fp.close()

    if not pcap_path.is_file() or pcap_path.stat().st_size == 0:
        raise SystemExit(f"[!] 抓包文件为空或不存在: {pcap_path}（日志: {log_path}）")
    print(f"[*] 已停抓: {pcap_path} ({pcap_path.stat().st_size:,} 字节)")


def parse_pdml(tshark: str, lua: str, pcap: str, display_filter: str) -> ET.Element | None:
    r = subprocess.run(
        [tshark, "-X", f"lua_script:{lua}", "-r", pcap, "-Y", display_filter, "-T", "pdml"],
        capture_output=True,
        text=True,
        errors="replace",
    )
    xml_start = r.stdout.find("<?xml")
    if xml_start < 0:
        if r.returncode != 0:
            raise SystemExit(f"[!] tshark 执行失败: {r.stderr.strip()}")
        return None
    return ET.fromstring(r.stdout[xml_start:])


def get_radio_id(dst_ip: str) -> int:
    if dst_ip.startswith("127.0.0."):
        try:
            return max(0, int(dst_ip.rsplit(".", 1)[1]) - 1)
        except ValueError:
            return 0
    return 0


def ensure_sim(sims: dict[str, SimReport], dst_ip: str) -> SimReport:
    if dst_ip not in sims:
        sims[dst_ip] = SimReport(radio_id=get_radio_id(dst_ip), dst_ip=dst_ip)
    return sims[dst_ip]


def parse_secure_log_counts(log_path: Path | None, sims: dict[str, SimReport]) -> int:
    if not log_path or not log_path.is_file():
        return 0
    total = 0
    text = log_path.read_text(encoding="utf-8", errors="replace")
    pat = re.compile(r"Secure log:.*Log item ID (0x[0-9a-fA-F]+),\s*\d+\s+\d+\s+(\d+)")
    for m in pat.finditer(text):
        log_id, sub = m.group(1).lower(), m.group(2)
        if log_id in {"0xb800", "0xb801", "0xb808", "0xb809", "0xb80a", "0xb80b", "0xb80c", "0xb814"}:
            total += 1
            if sub in ("1", "2"):
                ensure_sim(sims, f"127.0.0.{sub}").secure_log_nas += 1
    return total


def extract_sessions_from_5gs_pdml(root: ET.Element, sims: dict[str, SimReport]) -> None:
    for pkt in root.findall("packet"):
        dst_ip = "127.0.0.1"
        orig_frame = 0
        for proto in pkt.findall("proto"):
            if proto.get("name") == "ip":
                for f in proto.findall("field"):
                    if f.get("name") == "ip.dst":
                        dst_ip = f.get("show") or dst_ip
            elif proto.get("name") == "gsmtap_extra":
                for f in proto.iter("field"):
                    if f.get("name") in ("gsmtapv3.channel_number", "gsmtap_extra.arfcn") and f.get("show"):
                        orig_frame = int(f.get("show"))
        sim = ensure_sim(sims, dst_ip)

        msg_types = [f.get("show") for f in pkt.iter("field") if f.get("name") == "nas-5gs.mm.message_type"]
        sm_types = [f.get("show") for f in pkt.iter("field") if f.get("name") == "nas-5gs.sm.message_type"]

        # Pull authoritative PLMN from Registration request only (skip equivalent/roaming PLMNs in Accept)
        if "0x41" in msg_types:
            mccs = [f.get("show") for f in pkt.iter("field") if f.get("name") == "e212.mcc" and f.get("show")]
            mncs = [f.get("show") for f in pkt.iter("field") if f.get("name") == "e212.mnc" and f.get("show")]
            if mccs and mncs:
                sim.plmns.add(f"{mccs[0]}-{mncs[0]}")

        if "0x5d" in msg_types:  # Security mode command
            for f in pkt.iter("field"):
                name = f.get("name")
                val = f.get("show") or ""
                if name == "nas-5gs.mm.nas_sec_algo_enc" and val in ENC_ALGOS_5G:
                    label = ENC_ALGOS_5G[val]
                    if label not in sim.enc_5g:
                        sim.enc_5g.append(label)
                elif name == "nas-5gs.mm.nas_sec_algo_ip" and val in IP_ALGOS_5G:
                    label = IP_ALGOS_5G[val]
                    if label not in sim.ip_5g:
                        sim.ip_5g.append(label)

        if "0xc2" in sm_types:  # PDU session establishment accept
            sess = QosSession(rat="5G SA", frame=orig_frame)
            for f in pkt.iter("field"):
                name = f.get("name") or ""
                showname = f.get("showname") or ""
                show = f.get("show") or ""
                if name == "nas-5gs.sm.pdu_session_id" or ("PDU session identity:" in showname and sess.pdu_id == "?"):
                    m = re.search(r"\((\d+)\)", showname)
                    sess.pdu_id = show if show.isdigit() else (m.group(1) if m else sess.pdu_id)
                elif showname.startswith("DNN:"):
                    sess.dnn = showname.split(":", 1)[1].strip()
                elif "PDU session type:" in showname and sess.pdu_type == "?":
                    sess.pdu_type = showname.split("PDU session type:", 1)[1].split("(")[0].strip()
                elif "Slice/service type (SST):" in showname:
                    sess.sst = showname.split(":", 1)[1].strip()
                elif showname.startswith("5QI:"):
                    sess.five_qi = showname.split(":", 1)[1].strip()
                elif "Quality of Service Class Identifier (QCI):" in showname:
                    m = re.search(r"QCI\s*(\d+)", showname)
                    sess.qci = m.group(1) if m else show
                elif "Qos flow identifier:" in showname and not sess.qfi:
                    sess.qfi = showname.split(":", 1)[1].strip()
                elif "EPS bearer identity:" in showname and not sess.ebi:
                    m = re.search(r"EPS bearer identity:\s*(\d+)", showname)
                    if m:
                        sess.ebi = m.group(1)
                elif showname.startswith("Session-AMBR for downlink:"):
                    sess.session_ambr_dl = showname.split(":", 1)[1].split("(")[0].strip()
                elif showname.startswith("Session-AMBR for uplink:"):
                    sess.session_ambr_ul = showname.split(":", 1)[1].split("(")[0].strip()
                elif showname.startswith("Total APN-AMBR for downlink:"):
                    sess.apn_ambr_dl = showname.split(":", 1)[1].strip()
                elif showname.startswith("Total APN-AMBR for uplink:"):
                    sess.apn_ambr_ul = showname.split(":", 1)[1].strip()
            sim.sessions.append(sess)


def extract_4g_eps_sessions(tshark: str, lua: str, pcap: str, sims: dict[str, SimReport]) -> None:
    root = parse_pdml(tshark, lua, pcap, "nas-eps")
    if root is None:
        return
    for pkt in root.findall("packet"):
        dst_ip = "127.0.0.1"
        fnum = 0
        for proto in pkt.findall("proto"):
            if proto.get("name") == "frame":
                for f in proto.findall("field"):
                    if f.get("name") == "frame.number" and f.get("show"):
                        fnum = int(f.get("show"))
            elif proto.get("name") == "ip":
                for f in proto.findall("field"):
                    if f.get("name") == "ip.dst":
                        dst_ip = f.get("show") or dst_ip
        shownames = [f.get("showname") or "" for f in pkt.iter("field")]
        if any("Activate default EPS bearer context request" in s or "Activate dedicated EPS bearer context request" in s for s in shownames):
            sim = ensure_sim(sims, dst_ip)
            sess = QosSession(rat="4G LTE", frame=fnum)
            for s in shownames:
                if s.startswith("APN:"):
                    sess.dnn = s.split(":", 1)[1].strip()
                elif "Quality of Service Class Identifier (QCI):" in s:
                    m = re.search(r"QCI\s*(\d+)", s)
                    if m:
                        sess.qci = m.group(1)
                elif "EPS bearer identity:" in s and not sess.ebi:
                    sess.ebi = s.split(":", 1)[1].strip()
                elif s.startswith("Total APN-AMBR for downlink:"):
                    sess.apn_ambr_dl = s.split(":", 1)[1].strip()
                elif s.startswith("Total APN-AMBR for uplink:"):
                    sess.apn_ambr_ul = s.split(":", 1)[1].strip()
            if sess.qci or sess.dnn != "?":
                sim.sessions.append(sess)


def detect_operators_from_sip(tshark: str, lua: str, pcap: str, sims: dict[str, SimReport]) -> None:
    r = subprocess.run(
        [tshark, "-X", f"lua_script:{lua}", "-r", pcap, "-Y", "sip",
         "-T", "fields", "-E", "separator=|", "-e", "ip.dst", "-e", "sip.Request-Line", "-e", "sip.to.addr"],
        capture_output=True, text=True, errors="replace",
    )
    plmn_pat = re.compile(r"mnc(\d{2,3})\.mcc(\d{3})", re.IGNORECASE)
    for line in r.stdout.splitlines():
        if "|" not in line:
            continue
        dst_field = line.split("|", 1)[0].strip()
        if "," not in dst_field:
            continue  # Skip ambiguous bare 127.0.0.1 UP packets lacking inner IP wrapper
        dst_raw = dst_field.split(",")[0].strip()
        if not dst_raw.startswith("127.0.0."):
            continue
        sim = ensure_sim(sims, dst_raw)
        if sim.plmns:
            continue  # Prefer authoritative control-plane PLMN from Registration request
        for m in plmn_pat.finditer(line):
            sim.plmns.add(f"{m.group(2)}-{m.group(1)}")


def parse_pcap(pcap_path: str, tshark: str, lua: str, log_path: Path | None = None) -> tuple[dict[str, SimReport], int]:
    import scat.util as u
    import scat.writers.pcapwriter as pw

    sims: dict[str, SimReport] = {}
    sec_log_total = parse_secure_log_counts(log_path, sims)

    # Extract RRC sdap-Config QFI hints + raw outer/inner NAS-5GS bytes
    root = parse_pdml(tshark, lua, pcap_path, "nas-5gs || nr-rrc.sdap_Config_element")
    plain_fd, plain_pcap = tempfile.mkstemp(prefix="qci_inner_", suffix=".pcap")
    os.close(plain_fd)
    try:
        if root is not None:
            with pw.PcapWriter(plain_pcap) as writer:
                for pkt in root.findall("packet"):
                    fnum = 0
                    dst_ip = "127.0.0.1"
                    nas_hexes: list[str] = []
                    for proto in pkt.findall("proto"):
                        pname = proto.get("name")
                        if pname == "frame":
                            for f in proto.findall("field"):
                                if f.get("name") == "frame.number" and f.get("show"):
                                    fnum = int(f.get("show"))
                        elif pname == "ip":
                            for f in proto.findall("field"):
                                if f.get("name") == "ip.dst":
                                    dst_ip = (f.get("show") or dst_ip).split(",")[0]
                        elif pname == "nas-5gs" and proto.get("value"):
                            nas_hexes.append(proto.get("value"))

                    sim = ensure_sim(sims, dst_ip)
                    in_sdap = False
                    for f in pkt.iter("field"):
                        sn = f.get("showname") or ""
                        if "sdap-Config" in sn:
                            in_sdap = True
                        elif in_sdap and sn.startswith("QFI:"):
                            sim.rrc_qfis.add(sn.split(":", 1)[1].strip())
                            in_sdap = False

                    # Pick outer NAS container first if present
                    uniq = list(dict.fromkeys(h for h in nas_hexes if h.startswith("7e")))
                    raw_hex = next((h for h in uniq if len(h) >= 16 and h[2:4] in ("01", "02", "03", "04")), None)
                    if raw_hex is None and uniq:
                        raw_hex = uniq[0]
                    if raw_hex is None:
                        for f in pkt.iter("field"):
                            if f.get("name") in ("nr-rrc.DedicatedNAS_Message", "nr-rrc.dedicatedNAS_Message"):
                                v = f.get("value") or ""
                                if v.startswith("7e"):
                                    raw_hex = v
                                    break
                    if not raw_hex:
                        continue
                    b = bytes.fromhex(raw_hex)
                    inner = None
                    if len(b) > 7 and b[0] == 0x7E and b[1] in (1, 2, 3, 4) and b[7] == 0x7E:
                        inner = b[7:]
                    elif len(b) > 1 and b[0] == 0x7E and b[1] == 0x00:
                        inner = b
                    elif len(b) > 7 and b[0] == 0x7E and b[1] in (2, 4):
                        sim.ciphered_frames += 1
                    if inner:
                        sim.plain_frames += 1
                        hdr = u.create_gsmtap_header(
                            version=3, payload_type=u.gsmtapv3_types.NAS_5GS, arfcn=fnum, sub_type=0
                        )
                        writer.write_cp(hdr + inner, radio_id=sim.radio_id)

            inner_root = parse_pdml(tshark, lua, plain_pcap, "nas-5gs")
            if inner_root is not None:
                extract_sessions_from_5gs_pdml(inner_root, sims)
    finally:
        if os.path.exists(plain_pcap):
            os.remove(plain_pcap)

    extract_4g_eps_sessions(tshark, lua, pcap_path, sims)
    detect_operators_from_sip(tshark, lua, pcap_path, sims)
    return sims, sec_log_total


def print_report(sims: dict[str, SimReport], sec_log_total: int) -> int:
    print("\n================ 抓包解析结果 ================")
    if not sims:
        print("[!] 未在 pcap 中检测到任何 NAS-5GS / NAS-EPS 信令。请确认重连时已完成飞行模式开关。")
        return 2

    readable_count = 0
    for dst_ip in sorted(sims):
        sim = sims[dst_ip]
        print(f"\n[SIM / Radio {sim.radio_id}] ({sim.dst_ip}) {sim.operator_label()}")
        if sim.enc_5g:
            print(f"  NAS 加密算法: {', '.join(sim.enc_5g)} | 完整性: {', '.join(sim.ip_5g) or '-'}")
        if sim.sessions:
            readable_count += len(sim.sessions)
            for s in sim.sessions:
                ambr = f"DL {s.session_ambr_dl or s.apn_ambr_dl or '-'} / UL {s.session_ambr_ul or s.apn_ambr_ul or '-'}"
                extra = []
                if s.pdu_type != "?":
                    extra.append(s.pdu_type)
                if s.sst:
                    extra.append(f"SST={s.sst}")
                if s.qfi:
                    extra.append(f"QFI={s.qfi}")
                if s.ebi:
                    extra.append(f"EBI={s.ebi}")
                print(
                    f"  - [{s.rat}] Frame {s.frame} | DNN/APN: {s.dnn} | "
                    f"5QI: {s.five_qi or '-'} | QCI: {s.qci or '-'} | "
                    f"AMBR: {ambr}" + (f" | {', '.join(extra)}" if extra else "")
                )
        else:
            if sim.ciphered_frames > 0:
                enc_hint = f"（协商算法：{', '.join(sim.enc_5g)}）" if sim.enc_5g else ""
                print(f"  [!] 无法读取 5QI/QCI/DNN：检测到 {sim.ciphered_frames} 条已加密 NAS 信令{enc_hint}")
                if sim.secure_log_nas or sec_log_total:
                    cnt = sim.secure_log_nas or sec_log_total
                    print(f"      且基带启用了 Qualcomm Secure Log 加密（拦截到 {cnt} 条 0xB800–0xB814 加密日志），SCAT 无法解密。")
                if sim.rrc_qfis:
                    print(f"      仅从 RRC sdap-Config 可见 QFI={','.join(sorted(sim.rrc_qfis))}（QFI 不等于 5QI/QCI）。")
                print("      提示：若需测该卡数据会话，请先将其设为默认数据卡后再用支持非加密日志的模块/工具排查。")
            else:
                print("  [!] 未抓到 PDU Session Establishment Accept / EPS 默认承载激活信令。")
                if sim.secure_log_nas:
                    print(f"      检测到 {sim.secure_log_nas} 条 Qualcomm Secure Log 加密的 NAS 日志，SCAT 无法解密。")
    print("\n==============================================")
    return 0 if readable_count > 0 else 2


def main() -> int:
    parser = argparse.ArgumentParser(description="小米/高通机型一键抓取并解析 5QI/QCI/DNN/AMBR")
    parser.add_argument("--port", help="手动指定 Qualcomm Diagnostics 串口（如 COM3）")
    parser.add_argument("--out", help="抓包输出 .pcap 路径（默认 ./nas_capture_时间戳.pcap）")
    parser.add_argument("--pcap", help="离线解析已有 .pcap 文件（不触发抓包）")
    parser.add_argument("--log", help="离线解析时配套的 scat 日志文件（用于统计 Secure Log）")
    parser.add_argument("--parse-only", action="store_true", help="仅解析 --pcap，不抓包")
    parser.add_argument("--tshark", help="手动指定 tshark.exe 路径")
    parser.add_argument("--lua", help="手动指定 scat.lua 路径")
    parser.add_argument("--no-download-lua", action="store_true", help="缺少 scat.lua 时不自动下载")
    parser.add_argument("--no-rts-dsr", action="store_true", help="关闭串口 RTS/CTS 和 DSR/DTR 流控（卡住无数据时试用）")
    args = parser.parse_args()

    tshark = find_tshark(args.tshark)
    lua = find_scat_lua(args.lua, allow_download=not args.no_download_lua)

    if args.parse_only or args.pcap:
        if not args.pcap or not Path(args.pcap).is_file():
            raise SystemExit("[!] --parse-only 模式必须通过 --pcap 指定存在的抓包文件。")
        log_path = Path(args.log) if args.log else None
        sims, sec_total = parse_pcap(args.pcap, tshark, lua, log_path=log_path)
        return print_report(sims, sec_total)

    port = find_diag_port(args.port)
    ts = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    pcap_path = Path(args.out).resolve() if args.out else Path.cwd() / f"nas_capture_{ts}.pcap"
    log_path = pcap_path.with_suffix(".scat.log")

    run_capture(port, pcap_path, log_path, args.no_rts_dsr)
    sims, sec_total = parse_pcap(str(pcap_path), tshark, lua, log_path=log_path)
    return print_report(sims, sec_total)


if __name__ == "__main__":
    raise SystemExit(main())
