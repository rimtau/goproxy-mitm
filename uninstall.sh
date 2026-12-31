#!/usr/bin/env bash
# Gỡ goproxy-mitm khỏi Ubuntu. CA, flow, cấu hình và mật khẩu chỉ bị xóa khi bạn trả lời y.
set -Eeuo pipefail

module=github.com/rimtau/goproxy-mitm
etc=/etc/goproxy
var=/var/lib/goproxy
user=goproxy
default_bin=/usr/local/bin/goproxy-mitm
unit_dir=/etc/systemd/system

say() { printf '%s\n' "$*"; }
die() {
  printf 'Lỗi: %s\n' "$*" >&2
  exit 1
}

open_terminal() {
  if [[ -t 0 ]]; then
    exec 3<&0
  elif (: </dev/tty) 2>/dev/null; then
    exec 3</dev/tty
  else
    die "cần chạy trong terminal để hỏi trước khi xóa. Chưa gỡ gì."
  fi
}

# confirm chỉ thành công khi trả lời y; Enter nghĩa là không.
confirm() {
  local answer
  printf '%s [y/N] ' "$1" >&2
  IFS= read -r answer <&3 || die "chưa nhận được câu trả lời. Chưa gỡ gì."
  [[ $answer == [yY] || $answer == [yY][eE][sS] ]]
}

show() { systemctl show -p "$2" --value "$1"; }
exec_path() { show "$1" ExecStart | sed -n '1s/^{ path=\([^ ]*\) ;.*/\1/p'; }
is_ours() { [[ -f $1 && $(head -c4 "$1" | tr -d '\0') == $'\x7fELF' ]] && grep -qaF "$module" "$1"; }

# find_service giống trong install.sh.
find_service() {
  local file name path found=()
  service=''
  for file in "$unit_dir"/*.service /usr/local/lib/systemd/system/*.service /usr/lib/systemd/system/*.service; do
    [[ -f $file ]] || continue
    name=$(basename "$file" .service)
    if [[ $name != goproxy ]] && ! grep -qE '/etc/goproxy/|/var/lib/goproxy|goproxy-mitm' "$file"; then
      continue
    fi
    [[ " ${found[*]} " != *" $name "* ]] || continue
    path=$(exec_path "$name")
    if is_ours "$path"; then
      found+=("$name")
      service=$name
      bin=$(readlink -f "$path")
    elif [[ $name == goproxy ]]; then
      die "goproxy.service đang chạy ${path:-một lệnh không đọc được}, không phải file chạy của goproxy-mitm. Chưa gỡ gì."
    fi
  done
  if ((${#found[@]} > 1)); then
    die "có nhiều dịch vụ goproxy-mitm: ${found[*]}. Hãy gỡ tay. Chưa gỡ gì."
  fi
}

# capture_file in đường dẫn capture.file trong file cấu hình $1.
capture_file() {
  local file
  file=$(awk '
    /^[^ \t#]/ { inside = /^capture:/ }
    inside && /^[ \t]+file:/ {
      sub(/^[ \t]+file:[ \t]*/, ""); sub(/[ \t]+#.*$/, ""); gsub(/^["\047]|["\047]?[ \t]*$/, ""); print; exit
    }' "$1")
  case $file in
    '') ;;
    /*) say "$file" ;;
    *) say "$(dirname "$1")/$file" ;;
  esac
}

main() {
  local file path unit_file='' settings=() flows=() ca=() delete=()
  local drop_ca='' drop_flows='' drop_settings=''
  ((EUID == 0)) || die "cần quyền root, hãy chạy: sudo bash uninstall.sh"
  [[ -d /run/systemd/system ]] || die "máy này không chạy systemd"
  shopt -s nullglob
  bin=$default_bin
  find_service

  for file in "$etc"/*.yaml "$etc"/*.yml "$etc"/.env "$etc"/env "$etc"/environment "$etc"/*.env; do
    if [[ -f $file ]]; then settings+=("$file"); fi
  done
  if [[ -n $service ]]; then
    unit_file=$(show "$service" FragmentPath)
    # Bản cài thủ công có thể để cấu hình và mật khẩu ở nơi khác.
    path=$(show "$service" ExecStart | sed -nE '1s/.* --?config[ =]([^ ]+) .*/\1/p')
    while read -r file _; do
      if [[ -f $file && " ${settings[*]} " != *" $file "* ]]; then settings+=("$file"); fi
    done < <(printf '%s\n' "$path" && show "$service" EnvironmentFiles)
  fi
  if [[ -d $var ]]; then
    mapfile -t ca < <(find "$var/" -maxdepth 6 -type d -path '*/goproxy-mitm/ca')
    mapfile -t flows < <(find "$var/" -maxdepth 3 -type f \
      \( -name '*.jsonl' -o -name '*.jsonl.[0-9]*' -o -name '*.jsonl.lock' \))
  fi
  for file in "${settings[@]}"; do
    [[ $file == *.y*ml ]] || continue
    path=$(capture_file "$file")
    [[ -n $path ]] || continue
    for path in "$path" "$path".[0-9]* "$path".lock; do
      if [[ -f $path && " ${flows[*]} " != *" $path "* ]]; then flows+=("$path"); fi
    done
  done

  if [[ -z $service && ! -e $bin && ${#settings[@]} -eq 0 && ${#ca[@]} -eq 0 && ${#flows[@]} -eq 0 ]]; then
    say "Không thấy goproxy-mitm trên máy này."
    return
  fi
  if [[ -e $bin ]] && ! is_ours "$bin"; then
    die "$bin không phải goproxy-mitm. Chưa gỡ gì."
  fi

  # Hỏi hết rồi mới gỡ.
  open_terminal
  if [[ -n $service && ($service != goproxy || $bin != "$default_bin") ]]; then
    confirm "Dịch vụ $service được cài thủ công. Gỡ nó cùng $bin?" || die "đã dừng. Chưa gỡ gì."
  fi
  if ((${#ca[@]} > 0)); then
    say "CA cùng private key: ${ca[*]}"
    if confirm "Xóa CA? Cài lại sau này sẽ có CA mới, phải cài lại trên mọi client."; then drop_ca=1; fi
  fi
  if ((${#flows[@]} > 0)); then
    say "Flow đã ghi:"
    du -h "${flows[@]}"
    if confirm "Xóa flow?"; then drop_flows=1; fi
  fi
  if ((${#settings[@]} > 0)); then
    say "Cấu hình và mật khẩu: ${settings[*]}"
    if confirm "Xóa cấu hình và mật khẩu của upstream?"; then drop_settings=1; fi
  fi

  if [[ -n $service ]]; then
    systemctl stop "$service"
    systemctl disable "$service" 2>/dev/null || true
    rm -f "$unit_file"
    systemctl daemon-reload
    systemctl reset-failed "$service" 2>/dev/null || true
  fi
  rm -f "$bin"
  if [[ -n $drop_ca ]]; then delete+=("${ca[@]}"); fi
  if [[ -n $drop_flows ]]; then delete+=("${flows[@]}"); fi
  if [[ -n $drop_settings ]]; then delete+=("${settings[@]}"); fi
  if ((${#delete[@]} > 0)); then rm -rf -- "${delete[@]}"; fi

  # Chỉ dọn thư mục rỗng, để không xóa thứ gì chưa hỏi.
  for path in "$etc" "$var"; do
    if [[ -d $path ]]; then find "$path" -depth -type d -empty -delete; fi
  done
  if [[ ! -e $var ]] && [[ $(getent passwd "$user" | cut -d: -f6) == "$var" ]]; then
    userdel "$user"
  fi

  say ""
  say "Đã gỡ goproxy-mitm."
  for path in "$etc" "$var"; do
    if [[ -e $path ]]; then say "Còn giữ lại: $path"; fi
  done
  if [[ -e /usr/local/share/ca-certificates/goproxy-mitm.crt ]]; then
    say "Máy này vẫn tin CA. Để thôi tin, chạy:"
    say "  sudo rm /usr/local/share/ca-certificates/goproxy-mitm.crt && sudo update-ca-certificates --fresh"
  fi
  if [[ -n $drop_ca ]]; then
    say "Hãy gỡ CA khỏi các client đã cài, xem mục \"Gỡ CA\" trong README."
  fi
}

main "$@"
