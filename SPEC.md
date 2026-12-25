# SPEC: HTTPS debugging proxy

Tên tạm: `goproxy-mitm` (đổi tùy ý)

## 1. Mục tiêu

Proxy chạy trên máy cá nhân, cho phép:

1. Giải mã, xem và ghi lại traffic HTTP/HTTPS của thiết bị do người dùng quản lý.
2. Chuyển tiếp traffic ra ngoài qua upstream proxy (HTTP, HTTPS, SOCKS5).

```
Client --TLS (cert do CA nội bộ ký)--> Proxy --[upstream proxy]--TLS (cert thật)--> Server
```

## 2. Ngôn ngữ

Go, bản stable mới nhất. Ưu tiên thư viện chuẩn: `crypto/tls`, `crypto/x509`, `net/http`.
Thư viện ngoài được phép: `golang.org/x/net` (SOCKS5, HTTP/2, WebSocket), một thư viện đọc YAML.
Thêm thư viện khác phải hỏi trước.

## 3. Phạm vi

### Bản đầu (v0.1)

- HTTP/1.1, cả proxy thường và CONNECT
- Giải mã HTTPS, có danh sách host bỏ qua
- Upstream proxy có xác thực, chọn theo host
- Ghi flow ra file, in tóm tắt ra terminal

### Để sau

- v0.2: HTTP/2, WebSocket
- v0.3: giao diện web, sửa và replay request
- v0.4: script/addon

### Không làm

- HTTP/3/QUIC, transparent mode
- Vượt certificate pinning
- Giả TLS fingerprint
- Chạy như dịch vụ proxy công cộng

## 4. Giải mã HTTPS

### CA

- Tạo ở lần chạy đầu, riêng cho từng máy. Không bao giờ nhúng CA có sẵn vào mã nguồn hay file build.
- Lưu trong thư mục cấu hình của user. Trên Linux/macOS: thư mục `0700`, private key `0600`. Trên Windows: ACL chỉ cho user hiện tại.
- Nếu đã có CA thì dùng lại, không ghi đè. Nếu file hỏng thì báo lỗi và dừng.
- Lệnh `ca export` chỉ xuất chứng chỉ, không xuất private key.
- Chương trình không tự cài CA vào hệ thống, chỉ in hướng dẫn.

### Chứng chỉ cho từng host

- Khóa ECDSA P-256, thời hạn tối đa 397 ngày, `NotBefore` lùi 24 giờ để tránh lệch đồng hồ.
- Tên lấy từ SNI. Không có SNI thì lấy host trong CONNECT.
- Ghi vào SAN: DNS name hoặc IP SAN nếu host là địa chỉ IP.
- Cache LRU có giới hạn. Nhiều request đồng thời tới cùng host chỉ tạo một chứng chỉ.

### Kết nối tới server

- Luôn kiểm tra chứng chỉ thật của server. Sai thì trả 502 kèm lý do.
- Tắt kiểm tra chỉ được làm cho từng host qua `insecure_hosts`, và phải in cảnh báo.
- v0.1 chỉ quảng bá ALPN `http/1.1` ở cả hai phía.

### Bỏ qua giải mã

- Host khớp `passthrough` được tunnel nguyên vẹn, không giải mã, không ghi nội dung.
- Tunnel này vẫn đi qua upstream proxy theo đúng rule.
- Dữ liệu sau CONNECT không phải TLS: tunnel nguyên vẹn.
- Client từ chối chứng chỉ (thường do pinning): ghi rõ host, gợi ý thêm vào `passthrough`.

## 5. Upstream proxy

| Loại | Yêu cầu |
|---|---|
| `http://` | CONNECT cho HTTPS, absolute-form cho HTTP thường, Basic auth |
| `https://` | Như trên, kết nối tới proxy bọc TLS và có kiểm tra chứng chỉ |
| `socks5://` | Phân giải DNS tại máy local |
| `socks5h://` | Gửi hostname để proxy phân giải DNS |
| `direct` | Không qua proxy |

- Rule xét từ trên xuống, khớp đầu tiên thắng. Không khớp thì dùng `default`.
- Proxy lỗi thì trả 502, **không tự chuyển sang direct**, vì sẽ lộ IP thật.
- Với `http://`, `https://`, `socks5h://`: không được phân giải DNS của host đích tại local.
- `Proxy-Authorization` chỉ gửi tới proxy, không bao giờ tới server đích.
- Connection pool tách riêng theo từng upstream.
- Phân biệt rõ lỗi: không kết nối được proxy, sai xác thực (407), proxy không tới được đích, lỗi TLS của server.

## 6. Cấu hình

```yaml
listen: 127.0.0.1:8080

tls:
  passthrough:
    - "*.bank.example"
  insecure_hosts: []

upstreams:
  office:
    url: http://proxy.example:3128
    username_env: OFFICE_PROXY_USER
    password_env: OFFICE_PROXY_PASS
  tunnel:
    url: socks5h://127.0.0.1:1080

rules:
  - host: "*.internal.example"
    upstream: direct
  - host: "api.example.com"
    upstream: office
default: tunnel

capture:
  file: flows.jsonl
  max_body_bytes: 1048576
  redact_headers: [Authorization, Cookie, Set-Cookie, Proxy-Authorization]
```

- `*.example.com` khớp mọi subdomain, không khớp chính `example.com`.
- Mật khẩu chỉ đọc từ biến môi trường, không in ra log.
- Mặc định chỉ nghe `127.0.0.1`. Trước mốc M4b chỉ cho phép địa chỉ loopback, địa chỉ khác thì từ chối khởi động. Từ M4b, nghe địa chỉ khác phải bật xác thực client, nếu không thì từ chối khởi động.
- Sai cấu hình: báo đúng trường bị sai và dừng.

## 7. Xử lý HTTP

- Stream body, không đọc hết vào RAM. Chỉ bản ghi bị cắt theo `max_body_bytes`, dữ liệu gửi đi luôn đầy đủ.
- Không tự giải nén, không tự theo redirect.
- Xóa hop-by-hop header theo RFC 9110.
- Có timeout cho kết nối, TLS handshake và header. Không đặt timeout tổng cho response, để SSE và tải file lớn vẫn chạy.
- Client ngắt giữa chừng thì hủy request phía server.
- Phát hiện request trỏ về chính proxy để tránh vòng lặp.
- Hạn chế đã biết: `net/http` không giữ nguyên thứ tự và kiểu chữ hoa/thường của header.
- Hạn chế đã biết: khi server gửi `Connection: close, X-Hop`, `net/http` xóa header `Connection` trước khi proxy đọc được, nên `X-Hop` vẫn tới client. Các hop-by-hop header chuẩn vẫn bị xóa.

## 8. Các mốc và tiêu chí xong

**M1. HTTP proxy và CONNECT tunnel, chưa giải mã**
- Chỉ có cờ `-listen`, chưa đọc file cấu hình. Từ chối khởi động nếu địa chỉ không phải loopback.
- `curl -x http://127.0.0.1:8080 http://example.com` và bản `https://` đều trả 200.
- Client ngắt giữa chừng không làm rò goroutine.

**M2. Upstream proxy**
- Đọc cấu hình YAML theo mục 6. Sai cấu hình thì báo đúng trường và dừng.
- Test đủ http, https, socks5, socks5h, direct; có và không có xác thực.
- Test chứng minh proxy chết thì không có kết nối trực tiếp nào tới đích.
- Test chứng minh `socks5h` gửi hostname, không gửi IP.

**M3. Giải mã HTTPS**
- `curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com` trả 200.
- Có bộ ghi flow trong bộ nhớ. Test dùng bộ ghi này để chứng minh flow có nội dung đã giải mã. Chưa ghi ra file.
- Test: SNI, host là IP, cache đồng thời, server có chứng chỉ sai, passthrough.

**M4. Ghép giải mã với upstream**
- Mọi loại upstream ở M2 chạy đúng khi bật giải mã.
- Test chứng minh `Proxy-Authorization` không tới server đích.

**M4b. Xác thực client**
- Bổ sung trường cấu hình cho xác thực client (chốt khi lập kế hoạch mốc này).
- Chỉ khi bật xác thực client mới được nghe địa chỉ ngoài loopback.

**M5. Ghi flow ra file**
- Thêm ghi file, che header nhạy cảm và giới hạn body theo `max_body_bytes` vào bộ ghi flow của M3.
- File tải 1 GB đi qua mà RAM không tăng theo kích thước file.
- Header nhạy cảm được che trong file ghi.

Mọi mốc phải qua `go test -race ./...` và `go vet ./...`. Test dùng server và proxy giả chạy local, không phụ thuộc Internet.
