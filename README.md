<div align="center">

# Xiaomi QCI Checker

**小米 / 高通手机 5G SA & 4G LTE NAS 信令一键检测工具**

深色桌面 GUI + 命令行双模式 · 自动挂载 `05C6:901D` Diag 口 · 卡片式展示 **DNN / 5QI / QCI / AMBR**

<p>
  <img alt="Python" src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img alt="Platform" src="https://img.shields.io/badge/Platform-Windows%20%7C%20HyperOS-0078D4?style=flat-square" />
  <img alt="Network" src="https://img.shields.io/badge/NAS-5G%20SA%20%7C%204G%20LTE-10B981?style=flat-square" />
  <img alt="Dependencies" src="https://img.shields.io/badge/GUI%20Deps-Zero%20Extra-22D3EE?style=flat-square" />
</p>

<br />

<img src="docs/screenshot-gui.png" alt="Xiaomi QCI Checker 深色桌面界面实测效果" width="100%" />

<sub>上图为小米 14 Pro 实测双卡抓包直接渲染（已脱敏，不含手机号 / IMSI / UE IP / 序列号）</sub>

</div>

---

## 核心特性

| 能力 | 说明 |
| :--- | :--- |
| **深色桌面 GUI** | `qci_gui.pyw` 双击无黑框启动（复用本机 Edge/Chrome `--app` 独立窗口，**零额外 GUI 依赖**） |
| **四步可视化引导** | 实时显示「开启 Diag → 识别串口 → 飞行模式抓包 → 解析 QoS 卡片」状态与倒计时/字节数 |
| **智能排障诊断** | 没找到 `COMx` 时自动区分「`05C6:901D` 缺 `qcser.inf` 驱动（代码 28）」与「手机仍在 `VID_2717` 普通模式」 |
| **双卡卡片式展示** | 按 `Radio 0 / 1` 分卡渲染 `5QI`、`QCI`、`DL/UL AMBR`、`PDU Session Type`、`SST`、`QFI`、`EBI`、`Frame` |
| **加密透明报错** | 遇到 `128-5G-EA1` / `128-5G-EA2` + `DIAG_SECURE_LOG_F` 加密时明确告警并统计加密条数，拒绝静默空白 |
| **隐私安全** | 仅根据 PLMN（MCC/MNC）识别运营商，**不打印手机号、IMSI 或 UE IP**；`.gitignore` 默认屏蔽抓包与日志 |

## 工作原理

```text
小米手机 (Root)                      Windows 电脑
┌───────────────────────────┐       ┌──────────────────────────────────────┐
│ phone/diag-on.sh          │       │ qcser.inf 驱动 → COMx (05C6:901D)    │
│ configfs 挂载 ffs.diag    │ ────▶ │ scat (signalcat) 抓包 → .pcap        │
│ + ffs.adb，重绑 UDC       │  USB  │ tshark + scat.lua (GSMTAPv3) 解析    │
└───────────────────────────┘       │ 5G-EA0 明文剥离 7B 外层头 → GUI 卡片 │
                                    └──────────────────────────────────────┘
```

- 即使小米 14 Pro 正式版基带将 `0xB800–0xB814` OTA 日志锁在 **Qualcomm Secure Log（`DIAG_SECURE_LOG_F`）** 中，只要运营商空口协商 **`5G-EA0` 空加密**（如实测中国移动 5G SA），工具仍能从 `NR RRC` `dedicatedNAS-Message` 剥离 7 字节外层完整性保护头，完整解码出 `PDU Session Establishment Accept` 里的 `DNN`、`5QI`、`QCI` 和 `AMBR`。
- 若运营商协商真加密（如实测中国电信 **`128-5G-EA1`**）且基带锁死 Secure Log，工具会明确提示无法读取并给出原因拆解。

## 适用机型与依赖

- **已实测**：小米 14 Pro（骁龙 8 Gen 3 / `lanai.ta` / HyperOS，Root）。理论适用于其它已 Root 且内核保留 `ffs.diag` / `diag.diag` configfs function 的高通机型。
- **电脑端环境**：
  - Python `>= 3.10`
  - `pip install signalcat`（注意：PyPI 上 `scat` 是无关包，**务必装 `signalcat`**）
  - Wireshark / `tshark`（实测 `5.0.1`）
  - Microsoft Edge 或 Chrome（用于独立 `--app` 窗口；缺失时自动退回默认浏览器）
  - 高通 Diagnostics 串口驱动 `qcser.inf`（见下方折叠说明）

<details>
<summary><b>Windows 安装高通 qcser.inf 驱动（代码 28 时必看）</b></summary>

1. 从 [Microsoft Update Catalog](https://www.catalog.update.microsoft.com/) 搜索 `Qualcomm HS-USB Android DIAG 901D` 或 `VID_05C6&PID_901D&MI_00`。
2. 下载微软 WHQL 签名的 **`Qualcomm Incorporated - Ports - 2.1.2.2`**（64 位 `.cab`）。
3. 解压 `.cab`，在**管理员 PowerShell** 中仅安装串口驱动（不碰 ADB / 网卡）：
   ```powershell
   pnputil /add-driver .\qcser.inf /install
   ```
4. 确认设备管理器 → 端口（COM 和 LPT）出现 `Qualcomm HS-USB Android DIAG 901D (COMx)`。

</details>

## 快速开始

### 1. 开启手机 Diag 口（需 Root）

```powershell
adb push phone/diag-on.sh phone/diag-off.sh /data/local/tmp/
adb shell 'su -c "chmod +x /data/local/tmp/diag-on.sh /data/local/tmp/diag-off.sh"'
adb shell 'su -c "sh /data/local/tmp/diag-on.sh"'
```

### 2. 启动深色桌面 GUI（推荐）

双击 **`qci_gui.pyw`**（无黑框启动），或运行：

```powershell
python qci_gui.py
```

1. 点击 **「开始一键抓包」**（会自动识别 `COMx`，缺少 `scat.lua` 时自动按当前 `signalcat` 版本缓存到 `~/.cache/xiaomi-qci-checker/scat.lua`）。
2. 按顶部引导提示：**打开飞行模式 → 等 5 秒 → 关闭飞行模式 → 双卡恢复信号后点击「停抓并解析」**。
3. 查看结果卡片，支持一键 **「复制结果摘要」** 或点击 **「打开离线 PCAP」** 直接复查历史抓包。

### 3. 命令行模式（可选）

```powershell
# 交互式抓包并直接打印结果
python qci_check.py

# 离线解析已有抓包（同时传入配套日志可统计 Secure Log 条数）
python qci_check.py --parse-only --pcap nas_capture.pcap --log nas_capture.scat.log

# 常用参数：--port COM3 / --out capture.pcap / --no-rts-dsr / --lua path\to\scat.lua
```

### 4. 恢复手机默认 USB 模式

```powershell
adb shell 'su -c "sh /data/local/tmp/diag-off.sh"'
```

> 若备份文件已丢失，直接重启手机即可恢复默认 USB 配置。

## 常见坑与已知限制

| 问题 | 原因与处理 |
| :--- | :--- |
| **`setprop sys.usb.config diag,adb` 无效** | HyperOS 正式版删掉了 `init.qcom.usb.rc` 中的 diag 触发段；改用 `phone/diag-on.sh` 手动挂 `configfs` |
| **设备管理器代码 28，无 `COMx`** | 电脑缺高通 `qcser.inf` 驱动（展开上方折叠栏安装微软 WHQL 签名包即可） |
| **`scat -u` / `-l` 报 `NoBackendError`** | Windows 未装 `libusb` 后端；请始终使用 `-s COMx` 串口模式 |
| **`pip install scat` 装错包** | PyPI 上 `scat` 是无关项目 `Schrödinger's cat`；正确包名是 **`signalcat`** |
| **Wireshark 提示 `GSMTAP, unknown version (3)`** | 5G NR 信令使用 GSMTAPv3，需加载 `fgsect/scat` 的 `wireshark/scat.lua`（本工具已自动下载加载） |
| **电信卡显示无法读取 5QI/QCI** | 空口启用 `128-5G-EA1` 加密 + 基带 `DIAG_SECURE_LOG_F` 双重锁死，SCAT 无法解密；RRC `sdap-Config` 可见的 `QFI` 不等于 `5QI/QCI` |
| **副卡未出现上网 DNN** | 只有当前默认数据卡在重连时会主动建立上网 DNN（如 `cmnet` / `ctnet`）会话 |
| **`signalcat 2.1.2` `--qmdl` 小 bug** | 上游 `main.py` 判断用了 `if` 而非 `elif`，仅输出 `-F .pcap` 的本工具不受影响 |

## 仓库结构

```text
xiaomi-qci-checker/
├── qci_gui.py          # 深色现代桌面 GUI 后端（本地回环服务 + Edge/Chrome --app 窗口）
├── qci_gui.pyw         # Windows 无黑框双击启动器
├── ui/index.html       # 深色仪表盘前端（零构建、零外部 CDN）
├── qci_check.py        # 核心抓包、5G/4G NAS 解析与 CLI 入口
├── phone/
│   ├── diag-on.sh      # configfs 手动挂载 ffs.diag (05C6:901D)
│   └── diag-off.sh     # 还原原 USB 配置
└── docs/
    └── screenshot-gui.png
```
