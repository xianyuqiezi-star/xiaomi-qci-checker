#!/system/bin/sh
# 恢复 diag-on.sh 修改前的 configfs USB 配置
# 用法（需 root）：su -c "sh /data/local/tmp/diag-off.sh"

set -eu

G="/config/usb_gadget/g1"
CFG="$G/configs/b.1"
BACKUP="/data/local/tmp/xiaomi_diag_backup"

if [ "$(id -u)" -ne 0 ]; then
  echo "[!] 需要 root 权限，请用 su -c \"sh $0\" 运行" >&2
  exit 1
fi

if [ ! -f "$BACKUP" ]; then
  echo "[*] 未找到备份文件 $BACKUP，尝试通过 setprop 恢复默认 mtp,adb（若无效直接重启手机即可恢复）"
  setprop sys.usb.config mtp,adb 2>/dev/null || true
  exit 0
fi

OLD_VID=""
OLD_PID=""
OLD_UDC=""
while IFS= read -r line; do
  case "$line" in
    VID=*) OLD_VID="${line#VID=}" ;;
    PID=*) OLD_PID="${line#PID=}" ;;
    UDC=*) OLD_UDC="${line#UDC=}" ;;
  esac
done < "$BACKUP"

if [ -z "$OLD_UDC" ]; then
  OLD_UDC="$(getprop sys.usb.controller 2>/dev/null | tr -d '[:space:]' || true)"
fi

echo "" > "$G/UDC"
for link in "$CFG"/*; do
  [ -L "$link" ] && rm -f "$link"
done

[ -n "$OLD_VID" ] && echo "$OLD_VID" > "$G/idVendor"
[ -n "$OLD_PID" ] && echo "$OLD_PID" > "$G/idProduct"

while IFS= read -r line; do
  case "$line" in
    LINK=*)
      rest="${line#LINK=}"
      name="${rest%%=*}"
      target="${rest#*=}"
      [ -n "$name" ] && [ -n "$target" ] && ln -s "$target" "$CFG/$name"
      ;;
  esac
done < "$BACKUP"

if [ -n "$OLD_UDC" ]; then
  echo "$OLD_UDC" > "$G/UDC"
fi

rm -f "$BACKUP"
echo "[OK] 已恢复原 USB 配置：UDC=$(cat "$G/UDC" 2>/dev/null || true) VID=$(cat "$G/idVendor" 2>/dev/null || true) PID=$(cat "$G/idProduct" 2>/dev/null || true)"
