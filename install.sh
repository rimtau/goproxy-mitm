#!/usr/bin/env bash
# Cài hoặc cập nhật goproxy-mitm trên Ubuntu, chạy bằng systemd. Xem README, mục "Cài nhanh trên Ubuntu".
#
# Đã có cấu hình, mật khẩu hay CA thì script dùng tiếp và không ghi đè. Cài lỗi giữa chừng
# thì mọi thứ được đưa về như trước.
set -Eeuo pipefail

# Biến này chỉ dành cho bài thử. Mặc định chỉ tải bằng HTTPS từ GitHub.
releases=${GOPROXY_RELEASES_URL:-https://github.com/rimtau/goproxy-mitm/releases}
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

# Hoàn tác -------------------------------------------------------------------

tmp=''
done_ok=''
bin=''           # file chạy đang được thay
staged=''        # bản mới, trước khi đổi tên thành $bin
backup=''        # bản cũ của $bin
restart_unit=''  # dịch vụ cần chạy lại với bản cũ
new_unit=''
created=()       # file và thư mục do lần chạy này tạo
new_user=''

finish() {
  local code=$? i
  trap - EXIT
  set +e
  if [[ -z $done_ok && $code -ne 0 ]]; then
    if [[ -n $new_unit ]]; then
      systemctl disable --now "$new_unit" >/dev/null 2>&1
    fi
    if [[ -n $backup ]]; then
      mv -f "$backup" "$bin"
    fi
    for ((i = ${#created[@]} - 1; i >= 0; i--)); do
      rm -rf "${created[i]}"
    done
    # Dữ liệu có sẵn đã được giao cho user này thì phải giữ user lại.
    if [[ -n $new_user && ! -e $var ]]; then
      userdel "$user"
    fi
    systemctl daemon-reload
    if [[ -n $restart_unit ]]; then
      systemctl reset-failed "$restart_unit" 2>/dev/null
      systemctl restart "$restart_unit" && say "Đã quay lại bản cũ." >&2
    fi
  fi
  rm -rf "$tmp" "$backup" "$staged"
  exit "$code"
}

# Hỏi người dùng -------------------------------------------------------------

# open_terminal mở fd 3 để đọc câu trả lời, kể cả khi script được chạy bằng "curl | bash".
open_terminal() {
  if [[ -t 0 ]]; then
    exec 3<&0
  elif (: </dev/tty) 2>/dev/null; then
    exec 3</dev/tty
  else
    die "cần chạy trong terminal để nhập upstream và mật khẩu"
  fi
}

# ask gán câu trả lời vào answer. ask_secret không hiện những gì được gõ.
ask() {
  printf '%s' "$1" >&2
  IFS= read -r answer <&3 || die "chưa nhập xong"
}
ask_secret() {
  printf '%s' "$1" >&2
  IFS= read -rs answer <&3 || die "chưa nhập xong"
  printf '\n' >&2
}

valid_url() {
  local pattern='^(http|https|socks5|socks5h)://([A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\]):([0-9]{1,5})/?$'
  [[ $1 =~ $pattern ]] && ((10#${BASH_REMATCH[3]} >= 1 && 10#${BASH_REMATCH[3]} <= 65535))
}

ask_upstream() {
  say "Upstream là proxy mà mọi kết nối sẽ đi qua, dạng http://HOST:CỔNG."
  say "Dùng được http://, https://, socks5:// và socks5h://. Gõ direct nếu không dùng upstream;"
  say "khi đó các trang web thấy IP của máy này."
  while true; do
    ask "Upstream: "
    if [[ $answer == direct ]] || valid_url "$answer"; then
      url=$answer
      return
    elif [[ $answer == *@* ]]; then
      say "Đừng ghi user hay mật khẩu trong địa chỉ. Chúng được hỏi riêng ở bước sau." >&2
    else
      say "Địa chỉ cần có đủ loại, host và cổng, ví dụ http://proxy.example:3128." >&2
    fi
  done
}

ask_user() { # $1: câu hỏi
  while true; do
    ask "$1"
    case $answer in
      *[[:cntrl:]]*) say "User không được chứa ký tự điều khiển." >&2 ;;
      *:*) say "User không được chứa dấu hai chấm." >&2 ;;
      *) return ;;
    esac
  done
}

ask_password() {
  while true; do
    ask_secret "$1"
    case $answer in
      '') say "Mật khẩu không được để trống." >&2 ;;
      *[[:cntrl:]]*) say "Mật khẩu không được chứa ký tự điều khiển." >&2 ;;
      *) return ;;
    esac
  done
}

# Dịch vụ có sẵn --------------------------------------------------------------

show() { systemctl show -p "$2" --value "$1"; }
exec_path() { show "$1" ExecStart | sed -n '1s/^{ path=\([^ ]*\) ;.*/\1/p'; }
is_ours() { [[ -f $1 && $(head -c4 "$1" | tr -d '\0') == $'\x7fELF' ]] && grep -qaF "$module" "$1"; }

# find_service tìm dịch vụ đang chạy goproxy-mitm, do script này hay do người dùng tự tạo.
# Kết quả nằm trong service và bin; để trống nếu chưa có.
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
      die "goproxy.service đang chạy ${path:-một lệnh không đọc được}, không phải file chạy của goproxy-mitm. Chưa thay đổi gì."
    fi
  done
  if ((${#found[@]} > 1)); then
    die "có nhiều dịch vụ goproxy-mitm: ${found[*]}. Hãy gỡ bớt rồi chạy lại. Chưa thay đổi gì."
  fi
}

# Tải bản Release --------------------------------------------------------------

fetch() { curl -fsSL --proto "$proto" --retry 3 --connect-timeout 15 "$@"; }

# download tải và kiểm tra bản mới nhất, để ở $tmp/new.
download() {
  local asset page want got proto='=https'
  [[ $releases == https://* ]] || proto='=http,https'
  case $(uname -m) in
    x86_64) asset=goproxy-mitm-linux-amd64 ;;
    aarch64) asset=goproxy-mitm-linux-arm64 ;;
    *) die "chưa có bản cho loại chip $(uname -m); chỉ có amd64 và arm64" ;;
  esac
  page=$(fetch -I -o /dev/null -w '%{url_effective}' "$releases/latest") || die "không mở được $releases"
  tag=${page##*/tag/}
  [[ $page == */tag/* && $tag =~ ^v[0-9A-Za-z._-]+$ ]] || die "chưa có bản Release nào ở $releases"
  say "Đang tải $asset $tag..."
  fetch -o "$tmp/new" "$releases/download/$tag/$asset" || die "không tải được $asset $tag"
  fetch -o "$tmp/SHA256SUMS" "$releases/download/$tag/SHA256SUMS" || die "không tải được SHA256SUMS của $tag"
  want=$(awk -v name="$asset" '$2 == name { print $1 }' "$tmp/SHA256SUMS")
  got=$(sha256sum <"$tmp/new" | cut -d' ' -f1)
  [[ $want =~ ^[0-9a-f]{64}$ && $got == "$want" ]] || die "SHA-256 của file tải về không khớp SHA256SUMS. Chưa cài gì."
  is_ours "$tmp/new" || die "file tải về không phải goproxy-mitm. Chưa cài gì."
  say "SHA-256 khớp: $got"
}

# Cài ------------------------------------------------------------------------

# put_binary thay $bin trong một bước, và giữ bản cũ để hoàn tác.
put_binary() {
  local dir
  dir=$(dirname "$bin")
  staged=$(mktemp "$dir/.goproxy-mitm.XXXXXX")
  install -o root -g root -m 0755 "$tmp/new" "$staged"
  if [[ -e $bin ]]; then
    backup=$(mktemp "$dir/.goproxy-mitm.XXXXXX")
    cp -p "$bin" "$backup"
  else
    created+=("$bin")
  fi
  mv -f "$staged" "$bin"
}

lock_down() { # systemd đọc file này bằng quyền root trước khi đổi sang user của dịch vụ
  local file=$1
  if [[ -f $file && $(stat -Lc '%u %a' "$file") != '0 600' && $(stat -Lc '%u %a' "$file") != '0 400' ]]; then
    chown root:root "$file"
    chmod 600 "$file"
    say "Đã đặt lại quyền của $file để chỉ root đọc được."
  fi
}

# start chạy lại dịch vụ và chờ tới khi nó nghe được cổng.
start() {
  local since pid _
  since=$(date +%s)
  systemctl reset-failed "$1" 2>/dev/null || true
  systemctl restart "$1" || true
  for _ in {1..50}; do
    pid=$(show "$1" MainPID)
    if [[ $pid != 0 && $(ss -Hltnp) == *"pid=$pid,"* ]]; then
      return
    fi
    case $(show "$1" SubState) in failed | auto-restart | dead) break ;; esac
    sleep 0.2
  done
  journalctl -u "$1" --since "@$since" --no-pager -o cat -n 20 >&2 || true
  die "dịch vụ $1 không chạy được, xem log ở trên."
}

update() {
  local file
  say "Đã có dịch vụ $service, chạy $bin."
  while read -r file _; do
    lock_down "$file"
  done < <(show "$service" EnvironmentFiles)
  if cmp -s "$tmp/new" "$bin"; then
    say "$tag đã được cài sẵn, không có gì để cập nhật."
    return
  fi
  if ! systemctl is-active -q "$service"; then
    put_binary
    say "Đã cập nhật lên $tag. Dịch vụ đang tắt; bật bằng: sudo systemctl start $service"
    return
  fi
  restart_unit=$service
  put_binary
  start "$service"
  say "Đã cập nhật lên $tag. Cấu hình, mật khẩu và CA được giữ nguyên."
}

# env_quote viết giá trị theo cú pháp EnvironmentFile của systemd.
env_quote() {
  local v=$1
  v=${v//\\/\\\\}
  v=${v//\"/\\\"}
  v=${v//\$/\\\$}
  v=${v//\`/\\\`}
  printf '"%s"' "$v"
}

add_secret() { # $1: tên biến, $2: giá trị
  if [[ ! -e $etc/goproxy.env ]]; then
    install -o root -g root -m 0600 /dev/null "$etc/goproxy.env"
    created+=("$etc/goproxy.env")
  fi
  printf '%s=%s\n' "$1" "$(env_quote "$2")" >>"$etc/goproxy.env"
}

write_config() {
  config=$etc/proxy.yaml
  install -o root -g "$user" -m 0640 /dev/null "$config"
  created+=("$config")
  {
    say "# Sửa xong thì chạy: sudo systemctl restart goproxy"
    say "# Các trường khác: https://github.com/rimtau/goproxy-mitm#cấu-hình"
    say "listen: 127.0.0.1:$port"
    if [[ $url == direct ]]; then
      say "default: direct"
    else
      say "upstreams:"
      say "  my_upstream:"
      say "    url: \"$url\""
      if [[ -n $login ]]; then
        say "    # Tên biến, không phải giá trị. Giá trị nằm trong $etc/goproxy.env"
        say "    username_env: UPSTREAM_USER"
        say "    password_env: UPSTREAM_PASS"
      fi
      say "    # Bỏ dấu # ở dòng dưới nếu upstream đổi IP theo từng kết nối (rotating proxy)"
      say "    # reuse_connections: false"
      say "default: my_upstream"
    fi
    say ""
    say "# Bỏ dấu # để ghi flow. Body được ghi nguyên văn, kể cả mật khẩu và token."
    say "# capture:"
    say "#   file: $var/flows.jsonl"
    say "#   hosts: [\"example.com\", \"*.example.com\"]"
  } >"$config"
}

# find_files tìm cấu hình và file mật khẩu có sẵn trong /etc/goproxy.
find_files() {
  local file configs=()
  config=''
  env_files=()
  for file in "$etc"/*.yaml "$etc"/*.yml; do
    if [[ -f $file ]]; then configs+=("$file"); fi
  done
  if [[ -f $etc/proxy.yaml ]]; then
    config=$etc/proxy.yaml
  elif ((${#configs[@]} > 1)); then
    die "có nhiều file cấu hình: ${configs[*]}. Hãy đổi tên file cần dùng thành $etc/proxy.yaml. Chưa thay đổi gì."
  elif ((${#configs[@]} == 1)); then
    config=${configs[0]}
  fi
  for file in "$etc"/.env "$etc"/env "$etc"/environment "$etc"/*.env; do
    if [[ -f $file && $file != "$etc/goproxy.env" ]]; then env_files+=("$file"); fi
  done
  if [[ -f $etc/goproxy.env ]]; then env_files+=("$etc/goproxy.env"); fi
  for file in "$config" "${env_files[@]}"; do
    [[ $file =~ ^[A-Za-z0-9._/-]*$ ]] || die "tên file có ký tự lạ: $file. Hãy đổi tên rồi chạy lại."
  done
}

# missing_secrets in "username TÊN" hoặc "password TÊN" cho mỗi biến mà cấu hình cần nhưng
# chưa có file nào khai báo.
missing_secrets() {
  local kind name
  sed -E 's/(^|[[:space:]])#.*//' "$config" |
    { grep -oE "(username|password)_env:[[:space:]]*[\"']?[A-Za-z_][A-Za-z0-9_]*" || true; } |
    sed -E "s/_env:[[:space:]]*[\"']?/ /" | sort -u -k2,2 | sort -s -r -k1,1 |
    while read -r kind name; do
      if ((${#env_files[@]} == 0)) || ! grep -qE "^[[:space:]]*$name=" "${env_files[@]}"; then
        say "$kind $name"
      fi
    done
}

write_unit() {
  local file
  new_unit=goproxy
  created+=("$unit_dir/goproxy.service")
  {
    cat <<EOF
[Unit]
Description=goproxy-mitm HTTPS debugging proxy
Documentation=https://github.com/rimtau/goproxy-mitm
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
User=$user
Group=$user
EOF
    for file in "${env_files[@]}"; do
      say "EnvironmentFile=$file"
    done
    if [[ -n $xdg ]]; then
      say "Environment=XDG_CONFIG_HOME=$xdg"
    fi
    cat <<EOF
ExecStart=$bin -config $config
Restart=on-failure
RestartSec=2
StateDirectory=goproxy
StateDirectoryMode=0700
UMask=0077
LimitNOFILE=65536
LimitCORE=0
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
EOF
  } >"$unit_dir/goproxy.service"
}

install_new() {
  local kind name missing=() ca=() home base file url='' login='' password='' port=8080 names=() values=()
  xdg=''
  bin=$default_bin
  if [[ -e $bin ]] && ! is_ours "$bin"; then
    die "$bin đã có và không phải goproxy-mitm. Chưa thay đổi gì."
  fi
  find_files
  if [[ -d $var ]]; then
    mapfile -t ca < <(find "$var/" -maxdepth 6 -type d -path '*/goproxy-mitm/ca')
    ((${#ca[@]} <= 1)) || die "có nhiều CA: ${ca[*]}. Hãy chỉ giữ lại một. Chưa thay đổi gì."
  fi

  # Hỏi hết rồi mới thay đổi máy.
  if [[ -n $config ]]; then
    say "Dùng tiếp cấu hình có sẵn: $config"
    mapfile -t missing < <(missing_secrets)
    if ((${#missing[@]} > 0)); then
      open_terminal
      say "Cấu hình cần các biến sau, nhưng chưa có trong $etc:"
      for name in "${missing[@]}"; do
        read -r kind name <<<"$name"
        if [[ $kind == username ]]; then ask_user "User, biến $name: "; else ask_password "Mật khẩu, biến $name: "; fi
        names+=("$name")
        values+=("$answer")
      done
    fi
  else
    open_terminal
    while [[ -n $(ss -Hltn | awk -v p=":$port" 'substr($4, length($4) - length(p) + 1) == p') ]]; do
      ask "Cổng $port đang bận. Cổng khác cho proxy: "
      if [[ $answer =~ ^[0-9]{4,5}$ ]] && ((10#$answer >= 1024 && 10#$answer <= 65535)); then
        port=$((10#$answer))
      else
        say "Cổng phải từ 1024 tới 65535." >&2
      fi
    done
    ask_upstream
    if [[ $url != direct ]]; then
      say "Để trống user nếu upstream không cần đăng nhập."
      ask_user "User: "
      login=$answer
      if [[ -n $login ]]; then
        ask_password "Mật khẩu: "
        password=$answer
      fi
    fi
    if [[ -n $login ]]; then
      names=(UPSTREAM_USER UPSTREAM_PASS)
      values=("$login" "$password")
    fi
  fi

  if ! getent passwd "$user" >/dev/null; then
    useradd --system --user-group --home-dir "$var" --no-create-home --shell /usr/sbin/nologin "$user"
    new_user=1
  fi
  if [[ ! -d $var ]]; then
    created+=("$var")
    install -d -o "$user" -g "$user" -m 0700 "$var"
  fi
  chown -R "$user:$user" "$var/"
  if [[ ! -d $etc ]]; then
    created+=("$etc")
    install -d -o root -g root -m 0755 "$etc"
  fi

  for name in "${!names[@]}"; do
    add_secret "${names[name]}" "${values[name]}"
  done
  if [[ -z $config ]]; then
    write_config
  elif ! runuser -u "$user" -- test -r "$config"; then
    chgrp "$user" "$etc" "$config"
    chmod g+rx "$etc"
    chmod g+r "$config"
  fi
  find_files # gồm cả goproxy.env vừa tạo
  for file in "${env_files[@]}"; do
    lock_down "$file"
  done

  # CA nằm trong $XDG_CONFIG_HOME/goproxy-mitm/ca, mặc định là ~/.config/goproxy-mitm/ca.
  home=$(getent passwd "$user" | cut -d: -f6)
  base=$var/.config
  if ((${#ca[@]} == 1)); then
    base=$(dirname "$(dirname "${ca[0]}")")
  fi
  if [[ $base != "$home/.config" ]]; then
    xdg=$base
  fi

  put_binary
  write_unit
  systemctl daemon-reload
  start goproxy
  systemctl enable -q goproxy

  local as_user="sudo -u $user -H"
  if [[ -n $xdg ]]; then as_user="sudo -u $user env XDG_CONFIG_HOME=$xdg"; fi
  port=$(ss -Hltnp | awk -v pid="pid=$(show goproxy MainPID)," 'index($0, pid) && !n++ { print $4 }')
  cat <<EOF

Đã cài $tag. Proxy đang chạy ở $port và tự chạy khi bật máy.

Thử ngay:
  $as_user goproxy-mitm ca export > ca.pem
  curl --cacert ca.pem -x http://$port https://example.com

Cấu hình:  $config
Xem log:   journalctl -u goproxy -f
EOF
}

main() {
  ((EUID == 0)) || die "cần quyền root, hãy chạy: sudo bash install.sh"
  [[ -d /run/systemd/system ]] || die "máy này không chạy systemd"
  for tool in curl ss sha256sum runuser; do
    command -v "$tool" >/dev/null || die "thiếu lệnh $tool"
  done
  umask 022
  trap finish EXIT
  trap 'exit 130' INT TERM HUP
  tmp=$(mktemp -d)
  find_service
  download
  if [[ -n $service ]]; then update; else install_new; fi
  done_ok=1
}

main "$@"
