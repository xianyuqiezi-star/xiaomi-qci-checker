#!/system/bin/sh
# 在小米 HyperOS / 高通机型上通过 configfs 手动挂载 Qualcomm Diagnostics (05C6:901D)
# 原因：HyperOS 正式版通常已删除 init.qcom.usb.rc 中的 diag 配置段，setprop sys.usb.config diag,adb 无效。
# 用法（需 root）：su -c "sh /data/local/tmp/diag-on.sh"

set -eu

G="/config/usb_gadget/g1"
CFG="$G/configs/b.1"
BACKUP="/data/local/tmp/xiaomi_diag_backup"
VID="0x05c6"
PID="0x901d"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] 需要 root 权限，请用 su -c \"sh $0\" 运行" >&2
  exit 1
fi

if [ ! -d "$G" ] || [ ! -d "$CFG" ]; then
  echo "[!] 未找到 $CFG，当前设备可能不支持 configfs USB gadget" >&2
  exit 1
fi

# 选择 diag / adb function（优先 ffs.diag，兼容 diag.diag）
if [ -d "$G/functions/ffs.diag" ]; then
  DIAG_FUNC="ffs.diag"
elif [ -d "$G/functions/diag.diag" ]; then
  DIAG_FUNC="diag.diag"
else
  echo "[*] 未发现现成 ffs.diag / diag.diag，尝试创建 $G/functions/ffs.diag ..."
  if mkdir -p "$G/functions/ffs.diag" 2>/dev/null; then
    DIAG_FUNC="ffs.diag"
    echo "[!] 提醒：若电脑仍无法枚举 MI_00，需确认系统侧 FunctionFS diag 守护进程（如 diag/adbd）已挂载"
  else
    echo "[!] 无法创建 ffs.diag（内核可能未编译该 function 或权限受限）" >&2
    exit 1
  fi
fi

ADB_FUNC=""
if [ -d "$G/functions/ffs.adb" ]; then
  ADB_FUNC="ffs.adb"
fi

# 确认 UDC 控制器名称
UDC_NAME="$(cat "$G/UDC" 2>/dev/null | tr -d '[:space:]' || true)"
if [ -z "$UDC_NAME" ]; then
  UDC_NAME="$(getprop sys.usb.controller 2>/dev/null | tr -d '[:space:]' || true)"
fi
if [ -z "$UDC_NAME" ]; then
  UDC_NAME="$(ls /sys/class/udc 2>/dev/null | head -n 1 || true)"
fi
if [ -z "$UDC_NAME" ]; then
  echo "[!] 无法确定 UDC 控制器名称（sys.usb.controller 与 /sys/class/udc 均为空）" >&2
  exit 1
fi

# 首次运行时备份原 USB 配置，方便 diag-off.sh 恢复
if [ ! -f "$BACKUP" ]; then
  {
    echo "VID=$(cat "$G/idVendor" 2>/dev/null || true)"
    echo "PID=$(cat "$G/idProduct" 2>/dev/null || true)"
    echo "UDC=$UDC_NAME"
    for link in "$CFG"/*; do
      if [ -L "$link" ]; then
        echo "LINK=$(basename "$link")=$(readlink "$link")"
      fi
    done
  } > "$BACKUP"
  echo "[*] 已备份原 USB 配置到 $BACKUP"
fi

echo "[*] 正在切换 configfs 到 $VID:$PID ($DIAG_FUNC${ADB_FUNC:+ + $ADB_FUNC})，UDC=$UDC_NAME ..."

# 先解绑 UDC，再替换 function 软链与 VID/PID
echo "" > "$G/UDC"
for link in "$CFG"/*; do
  [ -L "$link" ] && rm -f "$link"
done

echo "$VID" > "$G/idVendor"
echo "$PID" > "$G/idProduct"

ln -s "$G/functions/$DIAG_FUNC" "$CFG/f1"
if [ -n "$ADB_FUNC" ]; then
  ln -s "$G/functions/$ADB_FUNC" "$CFG/f2"
fi

if ! echo "$UDC_NAME" > "$G/UDC"; then
  echo "[!] UDC 重新绑定失败，请执行 diag-off.sh 或重启手机恢复 USB" >&2
  exit 1
fi

sleep 1
echo "[OK] 已绑定 UDC=$(cat "$G/UDC") VID=$(cat "$G/idVendor") PID=$(cat "$G/idProduct")"
echo "     若 Windows 设备管理器出现代码 28（未安装驱动），请先安装高通 qcser.inf 驱动；"
echo "     识别为 Qualcomm HS-USB Android DIAG 901D (COMx) 后，在电脑运行 python qci_check.py"
