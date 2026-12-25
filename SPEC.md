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
Thư viện ngoài được phép: `golang.org/x/net` (SOCKS5, HTTP/2, WebSocket) `go.yaml.in/yaml/v3` (đọc YAML) và `golang.org/x/sys` (chỉ dùng để đặt quyền file trên Windows). Ghim phiên bản trong `go.mod`.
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
- Gồm `ca.pem` (chứng chỉ) và `ca-key.pem` (private key), lưu trong thư mục con `goproxy-mitm/ca`:
  - Linux/macOS: trong thư mục cấu hình của user (`$XDG_CONFIG_HOME`, mặc định `~/.config` trên Linux). Thư mục `0700`, private key `0600`.
  - Windows: trong `%LocalAppData%`, không dùng `%AppData%` vì thư mục đó có thể được đồng bộ sang máy khác. ACL chỉ cho user hiện tại, không kế thừa từ thư mục cha.
- Khóa ECDSA P-256, thời hạn 10 năm, path length 0 (không ký được CA khác).
- Nếu đã có CA thì dùng lại, không ghi đè. Báo lỗi và dừng, không tự sửa, khi: thiếu một trong hai file, file hỏng, key không khớp chứng chỉ, chứng chỉ không phải CA, CA hết hạn, hoặc quyền file quá rộng.
- Hai file được tạo trong thư mục tạm rồi đổi tên một lần, nên không bao giờ có CA tạo dở.
- Lệnh `ca export` chỉ xuất chứng chỉ, không xuất private key và không mở file private key. `-out FILE` ghi ra file mới, không ghi đè file đã có. Chưa có CA thì báo lỗi.
- Chương trình không tự cài CA vào hệ thống, chỉ in hướng dẫn cho Windows, Debian/Ubuntu và macOS, kèm tên CA để gỡ. README có cách gỡ CA trên cả ba.

### Chứng chỉ cho từng host

- Khóa ECDSA P-256, chỉ nằm trong RAM. Thời hạn tối đa 397 ngày và không hết hạn sau CA. `NotBefore` lùi 24 giờ để tránh lệch đồng hồ.
- Tên lấy từ SNI. Không có SNI thì lấy host trong CONNECT.
- Ghi vào SAN: DNS name hoặc IP SAN nếu host là địa chỉ IP.
- Cache LRU tối đa 1.000 host. Nhiều request đồng thời tới cùng host chỉ tạo một chứng chỉ.

### Kết nối tới server

- Kết nối TCP tới server được mở trước khi trả 200 cho CONNECT. Không kết nối được thì CONNECT nhận 502 hoặc 508.
- Request luôn tới địa chỉ ghi trong CONNECT, không theo header `Host`. Mỗi kết nối của client có kết nối riêng tới server.
- Luôn kiểm tra chứng chỉ thật của server theo SNI của client (không có SNI thì theo host trong CONNECT), trước khi gửi bất kỳ byte HTTP nào. Sai thì trả 502 kèm lý do cho request bên trong kết nối đã giải mã.
- Tắt kiểm tra chỉ được làm cho từng host qua `insecure_hosts`, và phải in cảnh báo.
- v0.1 chỉ quảng bá ALPN `http/1.1` ở cả hai phía.

### Bỏ qua giải mã

- Giải mã bật mặc định, kể cả khi không có `-config`. Khi khởi động, in rõ chế độ giải mã đang bật hay tắt và số host trong `passthrough`.
- `passthrough: ["*"]` tắt giải mã hoàn toàn; khi đó không tạo và không đọc CA.
- `passthrough` được so với host trong CONNECT và với SNI.
- Host khớp `passthrough` được tunnel nguyên vẹn, không giải mã, không ghi nội dung.
- Tunnel này vẫn đi qua upstream proxy theo đúng rule.
- Dữ liệu sau CONNECT không phải TLS, hoặc server gửi dữ liệu trước client: tunnel nguyên vẹn.
- ClientHello có thể bị chia thành nhiều gói TCP hoặc nhiều TLS record. Client phải gửi xong trong 10 giây, nếu không thì đóng kết nối.
- CONNECT xong mà chưa bên nào gửi byte nào trong 2 phút thì đóng cả hai đầu, kể cả tunnel không giải mã. Tunnel đã có dữ liệu rồi im lặng thì không bị đóng.

### Client từ chối chứng chỉ

- Lỗi khi bắt tay: ghi rõ host, gợi ý cài CA hoặc thêm host vào `passthrough`. Proxy không phân biệt chắc chắn được pinning với việc chưa cài CA, nên thông báo nêu cả hai.
- Bắt tay xong rồi client đóng mà không gửi request, ba lần liên tiếp với cùng host và chưa request nào tới được: cảnh báo có thể do pinning.
- Không tự thêm host vào `passthrough`.

### Log

- Log và thông báo lỗi không chứa path, query, header hay body của request và response đã giải mã. Chỉ ghi method, host, status và lý do.

### Hạn chế của v0.1 với host bị giải mã

- Request WebSocket nhận 501 kèm lý do, log gợi ý thêm host vào `passthrough`.
- Ứng dụng chỉ dùng HTTP/2 và server bắt client có chứng chỉ riêng (mTLS) cũng cần `passthrough`.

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
- `Proxy-Authorization` chỉ gửi tới proxy, không bao giờ tới server đích. Giá trị do client gửi luôn bị bỏ, không chuyển tới upstream hay server đích.
- Upstream trả 407 thì client nhận 502 ghi rõ sai xác thực, không nhận 407.
- Upstream `https://` có thể khai báo `ca_file`: các CA trong file được tin thêm bên cạnh CA của hệ thống, chỉ để xác thực đúng upstream đó. Không ảnh hưởng tới việc kiểm tra chứng chỉ của server đích hay upstream khác. `insecure_hosts` không áp dụng cho upstream.
- Upstream treo thì hết timeout phải trả 502. Timeout: kết nối TCP 10 giây, TLS với proxy 10 giây, chờ proxy trả lời CONNECT hoặc SOCKS5 30 giây.
- Connection pool tách riêng theo từng upstream. Với HTTPS đã giải mã, kết nối ra ngoài chỉ được dùng lại trong cùng một kết nối của client; hai kết nối của client không bao giờ dùng chung, kể cả khi tới cùng host.
- Mỗi upstream có tùy chọn `reuse_connections`, mặc định `true`. Khi `false`, mỗi request HTTP mở một kết nối mới tới upstream, dùng cho rotating proxy đổi IP theo kết nối.
  - Từng request trong HTTPS đã giải mã cũng theo tùy chọn này. Upstream được chọn theo host trong CONNECT. Kết nối mở sẵn lúc CONNECT dùng cho request đầu tiên.
  - Tunnel không giải mã, kể cả `passthrough`, luôn dùng một kết nối cho cả tunnel.
  - Khi `false`, server đích (hoặc upstream, với HTTP thường qua `http://` và `https://`) thấy thêm header `Connection: close`. Kết nối phía client vẫn được giữ mở.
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

- Chạy với `-config file.yaml`. Không có cờ này thì mọi kết nối là `direct`. `-listen` trên dòng lệnh được ưu tiên hơn `listen` trong file; cả hai đều phải hợp lệ.
- `default` bắt buộc có. Rule và `default` phải trỏ tới `direct` hoặc một upstream đã khai báo; `direct` là tên dành riêng.
- `*.example.com` khớp mọi subdomain, không khớp chính `example.com`. Không phân biệt hoa thường, bỏ dấu chấm cuối. Rule chỉ xét host, không xét cổng.
- URL của upstream phải có cổng, không có path, query hay `user:pass@`.
- Mật khẩu chỉ đọc từ biến môi trường, không in ra log hay thông báo lỗi. `username_env` và `password_env` phải khai báo cùng nhau; biến bị thiếu hoặc rỗng thì dừng.
- `reuse_connections` (tùy chọn) nhận `true` hoặc `false`; xem mục 5.
- `ca_file` (tùy chọn) chỉ dùng cho upstream `https://`. Đường dẫn tương đối tính từ thư mục chứa file cấu hình.
- `tls.passthrough` và `tls.insecure_hosts` dùng mẫu host giống rule. Riêng `passthrough` nhận thêm `"*"`. Mỗi mục trong `insecure_hosts` in một cảnh báo khi khởi động.
- Mục `capture` (tới M5) được đọc và kiểm tra, nhưng in cảnh báo là chưa có tác dụng.
- Trường lạ, trường trùng, hoặc nhiều tài liệu YAML trong một file: báo lỗi và dừng.
- Mặc định chỉ nghe `127.0.0.1`. Trước mốc M4b chỉ cho phép địa chỉ loopback, địa chỉ khác thì từ chối khởi động. Từ M4b, nghe địa chỉ khác phải bật xác thực client, nếu không thì từ chối khởi động.
- Sai cấu hình: báo đúng trường bị sai và dừng.

## 7. Xử lý HTTP

- Stream body, không đọc hết vào RAM. Chỉ bản ghi bị cắt theo `max_body_bytes`, dữ liệu gửi đi luôn đầy đủ.
- Không tự giải nén, không tự theo redirect.
- Xóa hop-by-hop header theo RFC 9110. `Connection: close` từ server không được chuyển về client và không làm đóng kết nối phía client.
- Gửi lại khi kết nối đứt, áp dụng cho cả HTTP thường và HTTPS đã giải mã:
  - Chỉ GET và HEAD không có body được tự gửi lại, tối đa một lần, và chỉ khi kết nối dùng lại bị đứt trước khi có byte phản hồi nào. Lần gửi lại đi qua đúng upstream đó.
  - Mọi method khác (POST, PUT, PATCH, DELETE...), dù không có body và dù có `Idempotency-Key`, không được gửi lại khi đã bắt đầu gửi. Client nhận 502 ghi rõ request không được gửi lại.
- Có timeout cho kết nối, TLS handshake và header. Không đặt timeout tổng cho response, để SSE và tải file lớn vẫn chạy.
- Client ngắt giữa chừng thì hủy request phía server.
- Phát hiện request trỏ về chính proxy để tránh vòng lặp, trả 508:
  - Đi `direct`: so IP thật lúc mở kết nối.
  - Đi qua upstream: chỉ chặn khi đích là loopback và trùng cổng proxy đang nghe. Loopback gồm `127.0.0.0/8`, `::1`, dạng IPv4-mapped IPv6, `localhost` và `localhost.`. Cổng khác thì đi theo rule bình thường.
  - URL của upstream trỏ về chính proxy thì từ chối khởi động.
- Hạn chế đã biết: khi đi qua upstream, tên miền khác `localhost` mà trỏ về proxy thì không bị phát hiện, vì không được phân giải DNS của đích tại local.
- Hạn chế đã biết: `net/http` không giữ nguyên thứ tự và kiểu chữ hoa/thường của header.
- Hạn chế đã biết: khi server gửi `Connection: close, X-Hop`, `net/http` xóa header `Connection` trước khi proxy đọc được, nên `X-Hop` vẫn tới client. Các hop-by-hop header chuẩn vẫn bị xóa.

## 8. Các mốc và tiêu chí xong

Thứ tự làm: M1, M2, M3, M4, M5, M4b. Tới khi xong M4b, proxy chỉ được nghe địa chỉ loopback.

**M1. HTTP proxy và CONNECT tunnel, chưa giải mã**
- Chỉ có cờ `-listen`, chưa đọc file cấu hình. Từ chối khởi động nếu địa chỉ không phải loopback.
- `curl -x http://127.0.0.1:8080 http://example.com` và bản `https://` đều trả 200.
- Client ngắt giữa chừng không làm rò goroutine.

**M2. Upstream proxy**
- Đọc cấu hình YAML theo mục 6. Sai cấu hình thì báo đúng trường và dừng.
- Test đủ http, https, socks5, socks5h, direct; có và không có xác thực.
- Test chứng minh proxy chết thì không có kết nối trực tiếp nào tới đích.
- Test chứng minh `socks5h` gửi hostname, không gửi IP.
- Test chứng minh `Proxy-Authorization` của client bị bỏ, và server đích không nhận header này khi đi `direct` hoặc SOCKS5.
- Test chứng minh mật khẩu proxy không xuất hiện trong log hay thông báo lỗi.
- Test: upstream trả 407 thì client nhận 502; upstream treo thì hết timeout trả 502 và không rò goroutine.

**M3. Giải mã HTTPS**
- `curl --cacert ca.pem -x http://127.0.0.1:8080 https://example.com` trả 200.
- Có bộ ghi flow trong bộ nhớ. Test dùng bộ ghi này để chứng minh flow có nội dung đã giải mã. Chưa ghi ra file, và chưa bật khi chạy chương trình vì tới M5 mới có giới hạn body.
- Host đi qua upstream cũng được giải mã. Test đủ các loại upstream là của M4.
- Test: SNI, host là IP, cache đồng thời, server có chứng chỉ sai, passthrough.
- Test chứng minh private key không có trong log, stdout, stderr hay output của `ca export`.
- Test chứng minh nội dung request đã giải mã (query, header, body) không có trong log, stdout hay stderr.
- Test: ClientHello gửi từng byte và ClientHello lớn; hai phía im lặng sau CONNECT thì đóng, không rò goroutine.

**M4. Ghép giải mã với upstream**
- Mọi loại upstream ở M2 chạy đúng khi bật giải mã.
- Test chứng minh `Proxy-Authorization` không tới server đích.
- Test đếm số kết nối tới upstream của HTTPS đã giải mã, với `reuse_connections` là `true` và `false`. Khi `false`, 3 request trên cùng một kết nối client tạo 3 kết nối tới upstream.
- Test chứng minh kết nối không bị dùng chung giữa các host, client hay upstream khác nhau.
- Test chứng minh request không bị gửi lặp khi kết nối dùng lại bị đứt, theo quy tắc ở mục 7.
- README có cách chạy, cách cài và gỡ CA trên Windows, Debian/Ubuntu và macOS.
- Actions có job chạy test trên macOS, chỉ chạy khi bấm tay (`workflow_dispatch`).

**M5. Ghi flow ra file**
- Thêm ghi file, che header nhạy cảm và giới hạn body theo `max_body_bytes` vào bộ ghi flow của M3.
- File tải 1 GB đi qua mà RAM không tăng theo kích thước file.
- Header nhạy cảm được che trong file ghi.

**M4b. Xác thực client** (làm sau M5)
- Bổ sung trường cấu hình cho xác thực client (chốt khi lập kế hoạch mốc này).
- Chỉ khi bật xác thực client mới được nghe địa chỉ ngoài loopback.

Mọi mốc phải qua `go test -race ./...` và `go vet ./...`. Test dùng server và proxy giả chạy local, không phụ thuộc Internet.
