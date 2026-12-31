# goproxy-mitm

HTTPS debugging proxy chạy trên máy của bạn. Nó giải mã HTTPS bằng CA tạo riêng trên từng máy, và có thể chuyển tiếp qua upstream proxy HTTP, HTTPS, SOCKS5 hay SOCKS5h. Chỉ dùng với thiết bị do bạn quản lý. Yêu cầu đầy đủ nằm trong [SPEC.md](SPEC.md).

## Chạy

```
go build -o bin/proxy ./cmd/proxy
./bin/proxy
./bin/proxy -config proxy.yaml
```

Trên Windows, dùng `go build -o bin\proxy.exe ./cmd/proxy`.

Mặc định proxy nghe `127.0.0.1:8080` và chỉ cho phép địa chỉ loopback. Thử nhanh mà chưa cần cài CA:

```
./bin/proxy ca export -out ca.pem
curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com
```

`ca export` chỉ có CA để xuất sau khi proxy đã chạy ít nhất một lần.

## Cài nhanh trên Ubuntu

Cài bản mới nhất từ [Releases](https://github.com/rimtau/goproxy-mitm/releases) và chạy proxy như một dịch vụ systemd. Dùng được trên máy amd64 và arm64, đã thử với Ubuntu 22.04 và 24.04.

```
curl -fsSLO https://raw.githubusercontent.com/rimtau/goproxy-mitm/main/install.sh
sudo bash install.sh
```

Script hỏi ba thứ:

- **Upstream**: địa chỉ và cổng, như `http://proxy.example:3128`. Dùng được `http://`, `https://`, `socks5://` và `socks5h://`. Gõ `direct` nếu không dùng upstream; khi đó các trang web thấy IP của máy này.
- **User**: để trống nếu upstream không cần đăng nhập.
- **Mật khẩu**: không hiện ra khi gõ hay dán.

Trước khi cài, script so SHA-256 của file tải về với `SHA256SUMS` trong cùng bản Release. Cài lỗi giữa chừng thì máy được đưa về như trước.

Thử proxy:

```
sudo -u goproxy env XDG_CONFIG_HOME=/var/lib/goproxy/.config goproxy-mitm ca export > ca.pem
curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com
```

Script không cài CA vào máy; xem [Cài CA](#cài-ca). Proxy chỉ nghe trên chính máy đó. Nếu Ubuntu là VPS, mở một đường hầm SSH từ máy của bạn rồi dùng `127.0.0.1:8080` ở máy bạn:

```
ssh -N -L 8080:127.0.0.1:8080 USER@VPS
```

### Các file

| Nội dung | Vị trí |
| --- | --- |
| Cấu hình | `/etc/goproxy/proxy.yaml` |
| User và mật khẩu của upstream | `/etc/goproxy/goproxy.env`, chỉ root đọc được |
| CA | `/var/lib/goproxy/.config/goproxy-mitm/ca` |
| Flow, nếu bạn bật `capture` | `/var/lib/goproxy/flows.jsonl` |
| Chương trình | `/usr/local/bin/goproxy-mitm` |

Dịch vụ chạy bằng user hệ thống `goproxy` và chỉ ghi được vào `/var/lib/goproxy`. Sau khi sửa cấu hình:

```
sudo systemctl restart goproxy
journalctl -u goproxy -n 20
```

Xem flow:

```
sudo -u goproxy goproxy-mitm flows list -file /var/lib/goproxy/flows.jsonl
```

### Cập nhật

Tải lại `install.sh` rồi chạy như lúc cài. Script không hỏi lại, chỉ thay chương trình và khởi động lại dịch vụ. Cấu hình, mật khẩu và CA được giữ nguyên. Nếu bản mới không chạy được, script quay lại bản cũ.

Với bản đã cài thủ công:

- **Đã có dịch vụ systemd** chạy goproxy-mitm: script chỉ thay file chạy mà dịch vụ đó đang dùng, không sửa file dịch vụ. File mật khẩu khai báo trong `EnvironmentFile` được đặt lại quyền để chỉ root đọc được.
- **Chỉ có file trong `/etc/goproxy` và `/var/lib/goproxy`**: script dùng tiếp cấu hình, file `.env` và CA ở đó, rồi tạo dịch vụ `goproxy`. Script chỉ hỏi user hay mật khẩu nào mà cấu hình cần nhưng chưa có.

### Gỡ

```
curl -fsSLO https://raw.githubusercontent.com/rimtau/goproxy-mitm/main/uninstall.sh
sudo bash uninstall.sh
```

Script hỏi riêng trước khi xóa CA, flow, và cấu hình cùng mật khẩu. Bấm Enter là giữ lại, và lần cài sau sẽ dùng tiếp. CA đã cài trên các client phải được gỡ riêng, xem [Gỡ CA](#gỡ-ca).

## Bắt đầu nhanh trên macOS

Làm lần lượt từ trên xuống, trong cùng một cửa sổ Terminal trừ khi có ghi khác. Chạy từng khối lệnh một.

### 1. Build

Cần [Go](https://go.dev/dl/) 1.21 trở lên. Go cũ hơn phiên bản ghi trong `go.mod` sẽ tự tải đúng phiên bản. Kho này là private, nên lấy mã nguồn theo một trong hai cách:

**Tải ZIP**, nếu `git` trên máy chưa đăng nhập GitHub: mở [trang của kho](https://github.com/rimtau/goproxy-mitm) trong trình duyệt đã đăng nhập, bấm **Code** > **Download ZIP**. Nếu trong Downloads vẫn là file `.zip` thì bấm đúp để giải nén. Rồi:

```
cd ~/Downloads/goproxy-mitm-main
```

**Hoặc dùng git**:

```
git clone https://github.com/rimtau/goproxy-mitm.git
cd goproxy-mitm
```

Sau đó build:

```
mkdir -p ~/proxy-debug
go build -o ~/proxy-debug/proxy ./cmd/proxy
cd ~/proxy-debug
```

Mọi bước sau chạy trong `~/proxy-debug`. Cấu hình, chứng chỉ và file flow cũng nằm ở đó.

### 2. Tạo cấu hình

```
cat > proxy.yaml <<'EOF'
listen: 127.0.0.1:8080
tls:
  # Dịch vụ của Apple từ chối kết nối bị giải mã
  passthrough:
    - "*.apple.com"
    - "*.icloud.com"
    - "*.icloud-content.com"
    - "*.cdn-apple.com"
    - "*.mzstatic.com"
upstreams:
  my_upstream:
    url: http://proxy.example:3128
    # Tên biến môi trường, không phải giá trị
    username_env: UPSTREAM_USER
    password_env: UPSTREAM_PASS
default: my_upstream
capture:
  file: flows.jsonl
  hosts: ["example.com", "*.example.com"]
EOF
nano proxy.yaml
```

Trong `nano`, sửa hai chỗ rồi bấm Ctrl+O, Enter, Ctrl+X:

- `url`: địa chỉ và cổng của upstream, không kèm user hay mật khẩu. Có thể dùng `http://`, `https://`, `socks5://` hoặc `socks5h://`.
- `capture.hosts`: các host bạn muốn ghi. `*.example.com` không gồm chính `example.com`, nên cần cả hai mẫu nếu muốn ghi cả hai. Nên giữ `example.com` để thử ở bước 5.

> [!IMPORTANT]
> Cửa sổ Chrome riêng ở bước 6 chỉ đưa traffic của chính nó qua proxy. Còn khi bật proxy cho cả máy ở bước 7, **mọi ứng dụng theo cài đặt proxy của macOS đều đi qua `default`**, kể cả host trong `passthrough`. Nếu upstream tính tiền theo dung lượng, hãy đặt `default: direct` và chỉ đưa host cần thiết qua upstream. Khi đó các host còn lại thấy IP thật của bạn.
>
> ```yaml
> rules:
>   - host: "*.example.com"
>     upstream: my_upstream
> default: direct
> ```

### 3. Nhập user và mật khẩu của upstream

Chạy từng dòng một. Giá trị bạn gõ không nằm trong dòng lệnh nên không vào lịch sử của zsh, và mật khẩu không hiện ra khi gõ hay dán.

```
IFS= read -r 'UPSTREAM_USER?User: '
```

```
IFS= read -rs 'UPSTREAM_PASS?Mật khẩu: '; echo
```

```
export UPSTREAM_USER UPSTREAM_PASS
```

Hai biến này chỉ có trong cửa sổ Terminal hiện tại; mở cửa sổ khác thì phải nhập lại. Đừng dùng `export UPSTREAM_PASS='...'`, vì cả dòng đó sẽ được lưu vào `~/.zsh_history`.

### 4. Chạy proxy

```
./proxy -config proxy.yaml
```

Lần đầu, proxy tạo CA và in tên của nó, dạng `goproxy-mitm CA 1a2b3c4d`. Để cửa sổ này chạy. Các bước sau dùng **cửa sổ Terminal thứ hai**, bắt đầu bằng:

```
cd ~/proxy-debug
```

### 5. Thử, rồi cài CA

Thử trước khi cài gì vào máy:

```
./proxy ca export -out ca.pem
curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com
```

Thấy nội dung HTML là proxy và upstream đã chạy đúng. Sau đó cài CA cho user của bạn; macOS sẽ hiện hộp thoại hỏi mật khẩu:

```
security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ca.pem
```

Kiểm tra lại, lần này không có `--cacert`:

```
curl -x http://127.0.0.1:8080 https://example.com
```

Vẫn thấy HTML là CA đã được tin. Nếu báo `SSL certificate problem`, hãy chạy lại lệnh cài: khi hộp thoại bị hủy, chứng chỉ vẫn nằm trong Keychain nhưng chưa được tin.

### 6. Mở một cửa sổ Chrome riêng (khuyên dùng)

```
open -na "Google Chrome" --args --user-data-dir="$HOME/proxy-debug/chrome" --proxy-server="http://127.0.0.1:8080" --disable-quic
```

Chỉ cửa sổ này đi qua proxy. Chrome thường ngày và các ứng dụng khác không đổi, và bạn không phải sửa cài đặt mạng. Cửa sổ này dùng profile riêng trong `~/proxy-debug/chrome`, nên ban đầu chưa đăng nhập trang nào.

Lần đầu, Chrome hiện hộp "Welcome to Google Chrome": bỏ chọn mục đặt làm trình duyệt mặc định nếu không muốn, rồi bấm **OK**. Nếu trang báo `NET::ERR_CERT_AUTHORITY_INVALID`, hãy làm lại phần cài CA ở bước 5, rồi thoát cửa sổ Chrome này và mở lại.

> [!WARNING]
> **WebRTC vẫn có thể đi ngoài proxy và làm lộ IP thật của bạn.** Trang gọi video, gọi thoại hay truyền dữ liệu trực tiếp dùng WebRTC qua UDP, mà proxy này không chuyển tiếp UDP. `--disable-quic` chỉ tắt HTTP/3, không tắt WebRTC.

### 7. Bật proxy cho cả máy (chỉ khi cần)

Dùng khi phải debug ứng dụng khác, hoặc trình duyệt khác Chrome. Nếu bước 6 đã đủ thì bỏ qua bước này. WebRTC cũng có thể đi ngoài proxy như ở bước 6.

1. Mở menu Apple > **System Settings** > **Network**, chọn mạng đang dùng (ví dụ Wi-Fi) > **Details** > **Proxies**.
2. Bật **Web proxy (HTTP)**, nhập server `127.0.0.1`, cổng `8080`.
3. Bật **Secure web proxy (HTTPS)**, cũng nhập `127.0.0.1` và `8080`. Không bật **Proxy server requires password**.
4. Bấm **OK**.

Hoặc dùng lệnh, thay `Wi-Fi` bằng tên trong `networksetup -listallnetworkservices` nếu bạn dùng mạng khác:

```
networksetup -setwebproxy Wi-Fi 127.0.0.1 8080
networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 8080
```

Trình duyệt đang mở cần thoát hẳn (Cmd+Q) rồi mở lại để nhận CA mới. Cài đặt này riêng cho từng mạng. Một số ứng dụng không theo nó, trong đó có `curl`: vẫn phải dùng `-x`.

### 8. Xem flow

Mở một trang thuộc `capture.hosts`, rồi:

```
./proxy flows list
```

```
./proxy flows show ID
```

Thay `ID` bằng mã trong `flows list`. Các tùy chọn khác nằm ở mục [Xem flow](#xem-flow). Body được ghi nguyên văn, xem [Body không được che](#body-không-được-che).

### 9. Tắt

Thoát cửa sổ Chrome riêng (Cmd+Q khi đang ở cửa sổ đó).

Nếu đã làm bước 7, **tắt proxy của macOS trước khi dừng chương trình**, nếu không trình duyệt và nhiều ứng dụng sẽ mất mạng. Tắt hai mục đã bật ở đó, hoặc:

```
networksetup -setwebproxystate Wi-Fi off
networksetup -setsecurewebproxystate Wi-Fi off
```

Rồi bấm Ctrl+C ở cửa sổ đang chạy proxy, và xóa mật khẩu khỏi cửa sổ đó:

```
unset UPSTREAM_USER UPSTREAM_PASS
```

Lần sau chỉ cần vào `~/proxy-debug` rồi làm lại bước 3, 4, rồi 6 hoặc 7. CA đã cài vẫn dùng được.

### 10. Gỡ CA khi không dùng nữa

Làm bước 9 trước. Xem tên CA đã cài:

```
security find-certificate -a -c "goproxy-mitm CA" ~/Library/Keychains/login.keychain-db | grep labl
```

Gỡ CA khỏi máy, thay `TÊN` bằng tên đó. macOS có thể hỏi mật khẩu:

```
security delete-certificate -c "TÊN" -t ~/Library/Keychains/login.keychain-db
```

Chạy lại lệnh `find-certificate`: không in gì là đã gỡ xong. Cuối cùng xóa CA cùng private key, rồi xóa thư mục chứa cấu hình, profile Chrome riêng và mọi flow đã ghi:

```
rm -r ~/Library/Application\ Support/goproxy-mitm/ca
rm -r ~/proxy-debug
```

## Cấu hình

```yaml
listen: 127.0.0.1:8080
tls:
  passthrough: ["*.bank.example"]   # không giải mã các host này
  http1_only: ["old.example"]       # giải mã nhưng không dùng HTTP/2
upstreams:
  office:
    url: http://proxy.example:3128
    username_env: OFFICE_PROXY_USER # tên biến môi trường, không phải giá trị
    password_env: OFFICE_PROXY_PASS
    reuse_connections: false
rules:
  - host: "*.internal.example"
    upstream: direct
default: office
```

### `reuse_connections`

- `true` (mặc định): các request trên cùng một kết nối của client dùng lại một kết nối tới upstream.
- Khi client và server cùng dùng HTTP/2, các stream chạy cùng lúc cũng dùng chung một kết nối. Với server HTTP/1.1, mỗi request đang chạy chiếm một kết nối.
- `false`: mỗi request mở một kết nối mới tới upstream, dùng cho rotating proxy đổi IP theo kết nối. Request sẽ chậm hơn vì phải nối và bắt tay TLS lại.
- Khi `false`, mỗi kết nối client chỉ được chạy 32 request HTTP/2 cùng lúc thay vì 100, vì mỗi request là một kết nối tới upstream.
- Khi `false`, **server đích thấy thêm header `Connection: close`** trong mỗi request HTTPS đã giải mã, trừ khi server dùng HTTP/2. Với HTTP thường, server đích thấy header này khi đi qua SOCKS5, còn khi đi qua `http://` hay `https://` thì upstream là bên thấy. Kết nối giữa client và proxy vẫn được giữ mở.
- Host trong `passthrough` không bị ảnh hưởng: cả tunnel luôn dùng một kết nối.

### Khi kết nối bị đứt

GET và HEAD được tự gửi lại tối đa một lần, nếu kết nối dùng lại bị đứt trước khi có phản hồi. Các method khác không bao giờ được tự gửi lại sau khi đã gửi: client nhận 502 và tự quyết định có thử lại không.

Với HTTP/2, quy tắc này cũng áp dụng khi server hủy stream (RST_STREAM) hoặc đang đóng kết nối (GOAWAY). Nếu server báo chắc chắn chưa xử lý request, lý do trong 502 có câu `the server did not process the request`, và client gửi lại được mà không sợ bị xử lý hai lần.

## HTTP/2

Với host được giải mã, proxy dùng HTTP/2 hoặc HTTP/1.1 tùy theo client và server hỗ trợ gì. Hai phía độc lập với nhau. HTTP thường và kết nối tới upstream luôn là HTTP/1.1. Xem giao thức mà client đang dùng:

```
curl --cacert ca.pem -x http://127.0.0.1:8080 -so /dev/null -w '%{http_version}\n' https://example.com
```

Kết quả `2` là HTTP/2, `1.1` là HTTP/1.1. Trên Windows, thay `/dev/null` bằng `NUL`, và dùng `curl.exe`; bản curl có sẵn trong Windows có thể không hỗ trợ HTTP/2. Khi có ghi flow, `proxy flows show ID` in giao thức của cả hai phía:

```
Protocol  client HTTP/2, server HTTP/1.1
```

Nếu một host chạy sai qua HTTP/2, tắt HTTP/2 cho riêng host đó rồi khởi động lại proxy. `"*"` là tắt cho mọi host:

```yaml
tls:
  http1_only: ["api.example.com", "*.old.example"]
```

- **421**: client gửi request của host khác trên kết nối này. Trình duyệt tự mở kết nối đúng rồi gửi lại.
- WebSocket trên host được giải mã chưa chạy được: thêm host vào `passthrough`.
- Log có `client cancels requests too quickly`: client đã hủy hơn 200 request gần như cùng lúc, nên kết nối của nó bị đóng. Request bị server hủy không được tính.
- Đặc điểm TLS và HTTP/2 mà server thấy là của Go, không phải của trình duyệt. Một số trang chặn vì lý do này.

## Ghi flow

```yaml
capture:
  file: flows.jsonl            # không có dòng này thì không ghi gì
  hosts: ["*.example.com"]     # chỉ ghi các host này; bỏ dòng này để ghi tất cả
  max_body_bytes: 1048576      # giữ lại tối đa cho mỗi chiều; 0 là không ghi body
  max_file_bytes: 104857600    # đầy thì xoay sang flows.jsonl.1, .2...
  max_files: 5                 # tính cả file đang ghi
  redact_headers: [X-Api-Key]  # thêm vào danh sách mặc định
  redact_query: [session]
```

Đường dẫn tương đối tính từ thư mục chứa file cấu hình. Các giá trị số ở trên là mặc định, nên flow chiếm tối đa 500 MiB. Chỉ user của bạn đọc được các file này; proxy từ chối ghi vào file mà người khác cũng có quyền.

### Body không được che

> [!WARNING]
> **Body được ghi nguyên văn.** Mật khẩu trong form đăng nhập, token trong JSON và dữ liệu cá nhân đều nằm nguyên trong file flow. Đừng gửi file này cho người khác khi chưa xem lại.

Cách hạn chế:

- `capture.hosts`: chỉ ghi những host bạn đang debug. Host khác vẫn được giải mã và chuyển tiếp bình thường.
- `max_body_bytes: 0`: không ghi body nào, chỉ ghi URL, header và dung lượng.
- `tls.passthrough`: không giải mã host đó, và không ghi gì về nó, kể cả khi truy cập bằng HTTP thường.

Những gì được che trong file, dữ liệu chuyển đi thì không đổi:

- Header `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization` và các header trong `redact_headers`. Chỉ giữ loại xác thực và độ dài, ví dụ `Bearer [redacted, 42 bytes]`.
- Tham số query tên `token`, `access_token`, `refresh_token`, `id_token`, `api_key`, `apikey`, `key`, `password`, `passwd`, `secret`, `client_secret`, `signature`, `sig`, `code`, chữ ký của AWS và Google, và các tên trong `redact_query`. Áp dụng cả cho URL trong `Referer`, `Location` và `Content-Location`.
- `user:pass@` trong URL.

Ngoài body, những thứ sau cũng **không được che**: path, tham số và header có tên khác, và URL nằm lồng trong giá trị của một tham số khác.

### Xem flow

```
proxy flows list -file flows.jsonl -host "*.example.com" -n 20
proxy flows show -file flows.jsonl ID
proxy flows show -file flows.jsonl -body response -out anh.png ID
```

- Các cờ phải đứng trước `ID`. Không có `-file` thì lệnh đọc `flows.jsonl` trong thư mục hiện tại, kèm các file đã xoay.
- `show` in tối đa 10 MB body sau khi giải nén (gzip, deflate, br, zstd), và báo khi bị cắt. Body nhị phân chỉ được mô tả; dùng `-body` và `-out` để lưu ra file, tối đa 100 MB.
- Trên PowerShell hãy dùng `-out` thay cho `>`, vì `>` có thể làm hỏng dữ liệu nhị phân.

### Khi đĩa đầy hoặc quá nhiều flow

Traffic không bao giờ phải chờ việc ghi. Khi đĩa lỗi, đầy hoặc quá chậm, proxy bỏ nguyên những flow không ghi được, cảnh báo kèm số lượng (gộp mỗi 30 giây), tự thử ghi lại, và in tổng số khi tắt.

## Cài CA

Lần chạy đầu, proxy tạo CA riêng cho máy và in tên, vị trí của nó. Lấy chứng chỉ bằng `proxy ca export -out ca.pem`, rồi cài trên client cần debug:

| Hệ điều hành | Lệnh |
| --- | --- |
| Windows | `certutil -user -addstore Root ca.pem` |
| Debian, Ubuntu | `sudo cp ca.pem /usr/local/share/ca-certificates/goproxy-mitm.crt && sudo update-ca-certificates` |
| macOS | `security add-trusted-cert -r trustRoot -k ~/Library/Keychains/login.keychain-db ca.pem` |

Windows và macOS có thể hỏi xác nhận hoặc mật khẩu. Một số ứng dụng, như Firefox, có thể dùng kho chứng chỉ riêng và cần cài riêng ở đó.

Không bao giờ chép `ca-key.pem` sang máy khác. Ai có file này đều có thể giả mạo mọi trang web với client đã cài CA.

## Gỡ CA

1. Gỡ CA khỏi mọi client đã cài. Thay `TÊN` bằng tên CA mà proxy in khi khởi động, dạng `goproxy-mitm CA 1a2b3c4d`:

   | Hệ điều hành | Lệnh |
   | --- | --- |
   | Windows | `certutil -user -delstore Root "TÊN"` |
   | Debian, Ubuntu | `sudo rm /usr/local/share/ca-certificates/goproxy-mitm.crt && sudo update-ca-certificates --fresh` |
   | macOS | `security delete-certificate -c "TÊN" -t ~/Library/Keychains/login.keychain-db` |

   Trên Debian và Ubuntu phải có `--fresh`, nếu không CA có thể vẫn được tin. Nếu đã cài vào Firefox hay ứng dụng khác thì gỡ ở đó nữa.

2. Tắt proxy, rồi xóa thư mục chứa CA và private key trên máy chạy proxy:

   | Hệ điều hành | Thư mục |
   | --- | --- |
   | Windows | `%LocalAppData%\goproxy-mitm\ca` |
   | Linux | `~/.config/goproxy-mitm/ca`, hoặc trong `$XDG_CONFIG_HOME` nếu có đặt. Nếu cài bằng `install.sh` thì dùng `uninstall.sh` |
   | macOS | `~/Library/Application Support/goproxy-mitm/ca` |

Lần chạy sau, proxy sẽ tạo CA mới và phải cài lại từ đầu.
