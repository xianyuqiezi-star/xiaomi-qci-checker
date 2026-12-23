# xiaomi-qci-checker

一键抓取并解析小米 / 高通手机（已 Root）的 5G SA / 4G LTE NAS 信令，直接打印各卡的 **DNN/APN、5QI、QCI、Session-AMBR / APN-AMBR**。

## 原理

1. **手机端（`phone/diag-on.sh`）**：通过 Linux `configfs`（`/config/usb_gadget/g1`）手动挂载 `ffs.diag`（兼容 `diag.diag`）与 `ffs.adb`，设置 `VID:PID = 05C6:901D` 并重新绑定 UDC，绕过 HyperOS 删除 `init.qcom.usb.rc` 中 diag 配置段导致 `setprop sys.usb.config diag,adb` 失效的问题。
2. **电脑端（`qci_check.py`）**：
   - 自动识别 `Qualcomm HS-USB Android DIAG` 串口（未检测到时会区分“缺高通 `qcser` 驱动”与“手机未切 diag 模式”并给出提示）。
   - 调用 `scat`（PyPI 包名 **`signalcat`**）抓取高通 diag 口 GSMTAP 流写入 `.pcap`（默认包含 `ip,nas,rrc`）。
   - 调用 `tshark` + `scat.lua`（解析 5G NR GSMTAPv3 必需）分析 pcap：
     - **即使高通基带把 `0xB800–0xB814` 锁在 `DIAG_SECURE_LOG_F` 里**，只要运营商协商了 **`5G-EA0` 空加密**（例如实测中国移动 5G SA），脚本会自动剥离 `NR RRC` `dedicatedNAS-Message` 的 7 字节外层完整性保护头，取出明文 `PDU Session Establishment Accept` 并解码出 `DNN`、`5QI`、Mapped EPS `QCI`、`QFI`、`AMBR`。
     - 若某张卡协商了真加密（如实测中国电信 **`128-5G-EA1`**）且基带开启 Secure Log，会**明确报错说明无法读取**（不会静默输出空结果）。
   - 运营商名称仅根据 `SIP REGISTER` 中的 PLMN（MCC/MNC）识别，**不打印手机号、IMSI 或 UE IP**。

## 适用机型与前置要求

- **已实测**：小米 14 Pro（骁龙 8 Gen 3 / `lanai.ta` / HyperOS，Root）。理论上适用于其它已 Root 且内核保留 `ffs.diag` / `diag` configfs function 的高通机型。
- **电脑端依赖**（Windows 已实测）：
  - Python `>= 3.10`
  - `pip install signalcat`（注意：PyPI 上的 `scat` 是另一个无关包，**务必装 `signalcat`**）
  - Wireshark / `tshark`（实测 Wireshark `5.0.1`）
  - **高通 Diagnostics 串口驱动（`qcser.inf`）**

### Windows 安装高通 `qcser.inf` 驱动

当手机运行 `diag-on.sh` 后，若设备管理器出现 `USB\VID_05C6&PID_901D&MI_00` 错误代码 **28**（未安装驱动）：

1. 从 [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) 搜索 `Qualcomm HS-USB Android DIAG 901D` 或 `VID_05C6&PID_901D&MI_00`，下载官方微软 WHQL 签名的 **`Qualcomm Incorporated - Ports - 2.1.2.2`**（64 位 `.cab`）。
2. 解压 `.cab`，在**管理员 PowerShell** 中只安装串口驱动（不碰 ADB / 网卡驱动）：
   ```powershell
   pnputil /add-driver .\qcser.inf /install
   ```
3. 确认设备管理器 → 端口（COM 和 LPT）出现 `Qualcomm HS-USB Android DIAG 901D (COMx)`。

## 使用步骤

### 1. 推送并开启手机 Diag 口

```powershell
adb push phone/diag-on.sh phone/diag-off.sh /data/local/tmp/
adb shell 'su -c "chmod +x /data/local/tmp/diag-on.sh /data/local/tmp/diag-off.sh"'
adb shell 'su -c "sh /data/local/tmp/diag-on.sh"'
```

### 2. 运行电脑端一键抓包解析

```powershell
python qci_check.py
```

- 自动识别 `COMx`，缺少 `scat.lua` 时会自动按已装 `signalcat` 版本从 `fgsect/scat` 下载到 `~/.cache/xiaomi-qci-checker/scat.lua`（也可用 `--lua path\to\scat.lua` 手动指定）。
- 提示开始抓包后：在手机上**开飞行模式 → 等 5 秒 → 关飞行模式 → 等双卡均恢复信号后按 `Enter`**，脚本会自动停抓并打印结果。
- 常用可选参数：
  - `--port COM3`：手动指定串口
  - `--out desk.pcap`：自定义输出路径
  - `--no-rts-dsr`：串口打开后卡住无握手日志时关闭硬件流控
  - `--parse-only --pcap nas_capture.pcap --log nas_capture.scat.log`：离线重新解析已有抓包

### 3. 抓完恢复手机 USB 模式

```powershell
adb shell 'su -c "sh /data/local/tmp/diag-off.sh"'
```

（若备份文件不存在或手机已重启，重启手机即可恢复默认 USB 配置。）

## 实测输出示例（脱敏）

以下为小米 14 Pro 实测解析结果（中国移动为默认数据卡，中国电信为副卡）：

```text
================ 抓包解析结果 ================

[SIM / Radio 0] (127.0.0.1) 中国移动 (460-002)
  NAS 加密算法: 5G-EA0 (空加密/明文) | 完整性: 128-5G-IA2
  - [5G SA] Frame 153 | DNN/APN: ims | 5QI: 5 | QCI: 5 | AMBR: DL 350 Mbps / UL 350 Mbps | Ipv6, SST=eMBB (1), QFI=1, EBI=5
  - [5G SA] Frame 197 | DNN/APN: cmnet | 5QI: 8 | QCI: 8 | AMBR: DL 1000 Mbps / UL 100 Mbps | Ipv4v6, SST=eMBB (1), QFI=1, EBI=6

[SIM / Radio 1] (127.0.0.2) 中国电信 (460-011)
  NAS 加密算法: 128-5G-EA1 (SNOW 3G) | 完整性: 128-5G-IA2
  [!] 无法读取 5QI/QCI/DNN：检测到 11 条已加密 NAS 信令（协商算法：128-5G-EA1 (SNOW 3G)）
      且基带启用了 Qualcomm Secure Log 加密（拦截到 52 条 0xB800–0xB814 加密日志），SCAT 无法解密。
      仅从 RRC sdap-Config 可见 QFI=1（QFI 不等于 5QI/QCI）。
      提示：若需测该卡数据会话，请先将其设为默认数据卡后再用支持非加密日志的模块/工具排查。

==============================================
```

## 已知坑与限制

1. **HyperOS 无法用 `setprop sys.usb.config diag,adb`**：正式版删掉了 `init.qcom.usb.rc` 中的 diag 触发段，必须通过 `configfs` 手动挂 `ffs.diag`。
2. **必须安装高通 `qcser.inf` 驱动**：否则 `05C6:901D MI_00` 会报错代码 28，不会生成 `COMx` 口。Windows 上不要用 `scat -u` / `-l`（`pyusb` 缺 `libusb` 后端会报 `NoBackendError`），走 `-s COMx` 最稳。
3. **PyPI 包名陷阱**：安装命令是 `pip install signalcat`，`pip install scat` 装到的是无关项目 `Schrödinger's cat`。
4. **Wireshark 5.0.1 原生不解 GSMTAPv3**：5G NR 信令必须加载 `fgsect/scat` 的 `wireshark/scat.lua`；脚本已自动处理。
5. **NAS 加密 + Secure Log 双重限制**：小米 14 Pro 正式版基带对 `0xB800–0xB814` 启用了 `DIAG_SECURE_LOG_F` 加密，SCAT 无法解密。因此只能读取**空口使用 `5G-EA0` 空加密**的运营商明文（如实测中国移动）；对启用 `128-5G-EA1` / `128-5G-EA2` 加密的运营商（如实测中国电信）无法从此抓包读出 `5QI`/`QCI`/`DNN`。
6. **副卡未建立数据会话**：只有当前默认数据卡在重连时才会主动发起上网 DNN（如 `cmnet` / `ctnet`）的 `PDU Session Establishment Request`。
7. **`signalcat 2.1.2` 上游小 bug**：`-t qc` 同时加 `--qmdl` 时，`main.py` 使用了 `if` 而非 `elif`，第一次停止后会再进一次 `run_diag()`；本工具只输出 `-F .pcap`，不受影响。
8. **隐私保护**：`.gitignore` 已屏蔽 `*.pcap` / `*.pcapng` / `*.log` / `*.qmdl`；切勿将抓包文件上传公开仓库（内含个人号码、IMSI、位置小区号与 IP）。
