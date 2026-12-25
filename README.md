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

## Cấu hình

```yaml
listen: 127.0.0.1:8080
tls:
  passthrough: ["*.bank.example"]   # không giải mã các host này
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
- `false`: mỗi request mở một kết nối mới tới upstream, dùng cho rotating proxy đổi IP theo kết nối. Request sẽ chậm hơn vì phải nối và bắt tay TLS lại.
- Khi `false`, **server đích thấy thêm header `Connection: close`** trong mỗi request HTTPS đã giải mã. Với HTTP thường, server đích thấy header này khi đi qua SOCKS5, còn khi đi qua `http://` hay `https://` thì upstream là bên thấy. Kết nối giữa client và proxy vẫn được giữ mở.
- Host trong `passthrough` không bị ảnh hưởng: cả tunnel luôn dùng một kết nối.

### Khi kết nối bị đứt

GET và HEAD được tự gửi lại tối đa một lần, nếu kết nối dùng lại bị đứt trước khi có phản hồi. Các method khác không bao giờ được tự gửi lại sau khi đã gửi: client nhận 502 và tự quyết định có thử lại không.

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
   | Linux | `~/.config/goproxy-mitm/ca`, hoặc trong `$XDG_CONFIG_HOME` nếu có đặt |
   | macOS | `~/Library/Application Support/goproxy-mitm/ca` |

Lần chạy sau, proxy sẽ tạo CA mới và phải cài lại từ đầu.
