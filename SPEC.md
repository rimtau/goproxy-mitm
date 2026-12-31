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
Thư viện ngoài được phép: `golang.org/x/net` (SOCKS5, HTTP/2, WebSocket) `go.yaml.in/yaml/v3` (đọc YAML) và `golang.org/x/sys` (chỉ dùng để đặt quyền và khóa file trên Windows). Riêng lệnh xem flow được dùng `github.com/andybalholm/brotli` và `github.com/klauspost/compress` để giải nén br và zstd; phần proxy không dùng hai thư viện này. Ghim phiên bản trong `go.mod`.
HTTP/2 dùng bản có sẵn trong `net/http`; chỉ test được dùng thêm `golang.org/x/net/http2/hpack`.
Thêm thư viện khác phải hỏi trước.

## 3. Phạm vi

### Bản đầu (v0.1)

- HTTP/1.1, cả proxy thường và CONNECT
- Giải mã HTTPS, có danh sách host bỏ qua
- Upstream proxy có xác thực, chọn theo host
- Ghi flow ra file, in tóm tắt ra terminal

### Để sau

- v0.2: HTTP/2 cho host được giải mã (đã chốt trong tài liệu này), WebSocket (chưa lập kế hoạch)
- v0.3: giao diện web, sửa và replay request
- v0.4: script/addon

### Không làm

- HTTP/3/QUIC, transparent mode
- Vượt certificate pinning
- Giả TLS fingerprint hoặc HTTP/2 fingerprint. Server và client thấy đặc điểm TLS và HTTP/2 của Go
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
- Quảng bá ALPN `h2` và `http/1.1` ở cả hai phía. Hai phía chọn độc lập: client dùng HTTP/2 với server chỉ có HTTP/1.1, hoặc ngược lại, đều chạy được.
- Host khớp `tls.http1_only` chỉ được quảng bá `http/1.1` ở cả hai phía. Xét theo host trong CONNECT và SNI.
- HTTP thường và kết nối tới upstream proxy vẫn là HTTP/1.1.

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
- Client chỉ nhận HTTP/2 mà host nằm trong `http1_only`: log nói rõ tùy chọn này là nguyên nhân.
- Bắt tay xong rồi client đóng mà không gửi request, ba lần liên tiếp với cùng host và chưa request nào tới được: cảnh báo có thể do pinning.
- Không tự thêm host vào `passthrough`.

### Log

- Log và thông báo lỗi không chứa path, query, header hay body của request và response đã giải mã. Chỉ ghi method, host, status và lý do.
- Mỗi request in một dòng tóm tắt khi kết thúc, kể cả khi không ghi flow, chỉ gồm method, host, status client nhận, dung lượng body của response và thời gian. Tunnel in một dòng `CONNECT` với tổng dung lượng hai chiều.
- Ký tự điều khiển trong dữ liệu từ client và server không bao giờ được in nguyên dạng ra terminal.

### Hạn chế với host bị giải mã

- Request WebSocket nhận 501 kèm lý do, log gợi ý thêm host vào `passthrough`. Qua HTTP/2, proxy không quảng bá WebSocket.
- Server bắt client có chứng chỉ riêng (mTLS) cần `passthrough`.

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
  - Với HTTPS đã giải mã và `true`: các stream của một kết nối client tới server HTTP/2 dùng chung một kết nối, chỉ mở thêm khi server hết chỗ cho stream mới. Với server HTTP/1.1, mỗi kết nối phục vụ một request tại một thời điểm rồi được dùng lại.
  - Với HTTPS đã giải mã và `false`: mỗi request hoặc stream dùng một kết nối riêng, đóng khi xong.
  - Từng request trong HTTPS đã giải mã cũng theo tùy chọn này. Upstream được chọn theo host trong CONNECT. Kết nối mở sẵn lúc CONNECT dùng cho request đầu tiên.
  - Tunnel không giải mã, kể cả `passthrough`, luôn dùng một kết nối cho cả tunnel.
  - Khi `false`, server đích (hoặc upstream, với HTTP thường qua `http://` và `https://`) thấy thêm header `Connection: close`, trừ khi nó dùng HTTP/2 vì HTTP/2 không có header này. Kết nối phía client vẫn được giữ mở.
- Phân biệt rõ lỗi: không kết nối được proxy, sai xác thực (407), proxy không tới được đích, lỗi TLS của server.

## 6. Cấu hình

```yaml
listen: 127.0.0.1:8080

tls:
  passthrough:
    - "*.bank.example"
  insecure_hosts: []
  http1_only: []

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
  hosts: ["*.example.com"]
  max_body_bytes: 1048576
  max_file_bytes: 104857600
  max_files: 5
  redact_headers: [X-Api-Key]
  redact_query: [session]
```

- Chạy với `-config file.yaml`. Không có cờ này thì mọi kết nối là `direct`. `-listen` trên dòng lệnh được ưu tiên hơn `listen` trong file; cả hai đều phải hợp lệ.
- `default` bắt buộc có. Rule và `default` phải trỏ tới `direct` hoặc một upstream đã khai báo; `direct` là tên dành riêng.
- `*.example.com` khớp mọi subdomain, không khớp chính `example.com`. Không phân biệt hoa thường, bỏ dấu chấm cuối. Rule chỉ xét host, không xét cổng.
- URL của upstream phải có cổng, không có path, query hay `user:pass@`.
- Mật khẩu chỉ đọc từ biến môi trường, không in ra log hay thông báo lỗi. `username_env` và `password_env` phải khai báo cùng nhau; biến bị thiếu hoặc rỗng thì dừng.
- `reuse_connections` (tùy chọn) nhận `true` hoặc `false`; xem mục 5.
- `ca_file` (tùy chọn) chỉ dùng cho upstream `https://`. Đường dẫn tương đối tính từ thư mục chứa file cấu hình.
- `tls.passthrough`, `tls.insecure_hosts` và `tls.http1_only` dùng mẫu host giống rule. Riêng `passthrough` và `http1_only` nhận thêm `"*"`. Mỗi mục trong `insecure_hosts` in một cảnh báo khi khởi động.
- `tls.http1_only` tắt HTTP/2 cho các host khớp, `"*"` là tắt cho mọi host. Dòng trạng thái giải mã khi khởi động ghi số mục trong danh sách.
- `capture`: xem mục 8. Không có `capture.file` thì không ghi gì và không tạo file; các trường `capture` khác khi đó chỉ được kiểm tra và in một cảnh báo.
  - `file`: đường dẫn tương đối tính từ thư mục chứa file cấu hình.
  - `hosts`: chỉ ghi các host khớp, cùng cú pháp với `passthrough`. Để trống thì ghi tất cả.
  - `max_body_bytes`: mặc định 1 MiB cho mỗi chiều, tối đa 16 MiB. `0` là không ghi body.
  - `max_file_bytes` (mặc định 100 MiB) ít nhất bằng 4 lần `max_body_bytes` cộng 1 MiB. `max_files` (mặc định 5) tính cả file đang ghi, từ 1 tới 1000.
  - `redact_headers` và `redact_query` được cộng vào danh sách mặc định, không thay thế.
- Trường lạ, trường trùng, hoặc nhiều tài liệu YAML trong một file: báo lỗi và dừng.
- Mặc định chỉ nghe `127.0.0.1`. Trước mốc M4b chỉ cho phép địa chỉ loopback, địa chỉ khác thì từ chối khởi động. Từ M4b, nghe địa chỉ khác phải bật xác thực client, nếu không thì từ chối khởi động.
- Sai cấu hình: báo đúng trường bị sai và dừng.

## 7. Xử lý HTTP

- Stream body, không đọc hết vào RAM. Chỉ bản ghi bị cắt theo `max_body_bytes`, dữ liệu gửi đi luôn đầy đủ.
- Không tự giải nén, không tự theo redirect.
- Xóa hop-by-hop header theo RFC 9110. `Connection: close` từ server không được chuyển về client và không làm đóng kết nối phía client.
- Chuyển trailer của request tới server, kể cả trailer client không khai báo trước trong header `Trailer`. Bỏ cả tên lẫn giá trị của `Proxy-Authorization`, `Content-Length` và các hop-by-hop header, gồm cả tên được liệt kê trong `Connection`.
- Xóa header `Alt-Svc` trong response gửi cho client, kể cả response 1xx, với HTTP thường và HTTPS đã giải mã, để client không chuyển sang HTTP/3 và đi vòng qua proxy. File flow vẫn ghi header gốc. Host khớp `passthrough` không đổi: tunnel giữ nguyên, và response HTTP thường của host đó vẫn có `Alt-Svc`.
- Gửi lại khi kết nối đứt, áp dụng cho cả HTTP thường và HTTPS đã giải mã:
  - Chỉ GET và HEAD không có body được tự gửi lại, tối đa một lần, và chỉ khi kết nối dùng lại bị đứt trước khi có byte phản hồi nào. Lần gửi lại đi qua đúng upstream đó.
  - Với HTTP/2, quy tắc trên áp dụng cho cả kết nối đứt, GOAWAY, REFUSED_STREAM và RST_STREAM. "Kết nối dùng lại" là kết nối đã phục vụ ít nhất một request trước đó.
  - Request chưa gửi byte nào được chuyển sang kết nối khác, với mọi method. Đây không phải là gửi lại.
  - Mọi method khác (POST, PUT, PATCH, DELETE...), dù không có body và dù có `Idempotency-Key`, không được gửi lại khi đã bắt đầu gửi. Client nhận 502 ghi rõ request không được gửi lại.
  - Khi server báo chắc chắn chưa xử lý request (REFUSED_STREAM, hoặc GOAWAY không tính tới request đó), lý do trong 502 nói thêm điều này, để client biết là gửi lại được. Không nói vậy khi kết nối đứt hoặc với mã lỗi khác.
- Có timeout cho kết nối, TLS handshake và header. Không đặt timeout tổng cho response, để SSE và tải file lớn vẫn chạy.
- Client ngắt giữa chừng thì hủy request phía server.
- Phát hiện request trỏ về chính proxy để tránh vòng lặp, trả 508:
  - Đi `direct`: so IP thật lúc mở kết nối.
  - Đi qua upstream: chỉ chặn khi đích là loopback và trùng cổng proxy đang nghe. Loopback gồm `127.0.0.0/8`, `::1`, dạng IPv4-mapped IPv6, `localhost` và `localhost.`. Cổng khác thì đi theo rule bình thường.
  - URL của upstream trỏ về chính proxy thì từ chối khởi động.
- Hạn chế đã biết: khi đi qua upstream, tên miền khác `localhost` mà trỏ về proxy thì không bị phát hiện, vì không được phân giải DNS của đích tại local.
- Hạn chế đã biết: `net/http` không giữ nguyên thứ tự và kiểu chữ hoa/thường của header.
- Hạn chế đã biết: khi server gửi `Connection: close, X-Hop`, `net/http` xóa header `Connection` trước khi proxy đọc được, nên `X-Hop` vẫn tới client. Các hop-by-hop header chuẩn vẫn bị xóa.

### HTTP/2 với host đã giải mã

- `:authority` phải trùng tên với SNI, không có SNI thì trùng với host trong CONNECT. Không phân biệt hoa thường, bỏ qua dấu chấm cuối. Cổng nếu có ghi thì phải trùng cổng trong CONNECT. Sai thì trả 421: không mở kết nối, không gửi đi, không ghi flow.
- Header `host` mâu thuẫn với `:authority`: trả 400. Quy tắc cho HTTP/1.1 không đổi.
- Mỗi kết nối client có tối đa 100 stream đồng thời, hoặc 32 khi `reuse_connections` là `false`, báo qua `SETTINGS_MAX_CONCURRENT_STREAMS`.
- Header của request tối đa 1 MiB, quá thì 431; tối đa 500 trường, theo giới hạn mặc định của `net/http`. Client đã được báo giới hạn này qua SETTINGS mà vẫn gửi vượt xa thì bị đóng kết nối. Header của response tối đa 1 MiB, quá thì 502, kể cả khi server dùng HTTP/1.1.
- Client hủy stream quá nhanh thì bị đóng kết nối kèm một cảnh báo: cho phép dồn tối đa 200 lần, sau đó 20 lần mỗi giây. Chỉ tính stream do client hủy, không tính stream do server, upstream hoặc proxy kết thúc.
- Mỗi stream có bộ đệm nhận riêng: 256 KiB từ client, 1 MiB từ server. Bộ đệm của kết nối đủ cho mọi stream, nên một stream bị nghẽn không chặn stream khác. RAM không tăng theo kích thước body.
- Dữ liệu được đẩy đi ngay, theo cả hai chiều cùng lúc, để SSE và gRPC streaming chạy đúng. Chuyển trailer cả hai chiều, kể cả khi request có `Content-Length`. Response gRPC chỉ có trailer không bị thêm header.
- Hủy một stream chỉ ảnh hưởng stream đó, ở cả hai phía. Sau GOAWAY, stream mới dùng kết nối mới, stream server còn nhận thì chạy tới hết.
- Không gửi PING định kỳ, vì một số server gRPC cắt client gửi PING nhiều.
- Hạn chế đã biết của `net/http`: server hủy stream giữa chừng thì client luôn thấy mã `INTERNAL_ERROR`; trailer của request HTTP/2 mà client không khai báo trước trong header `trailer` bị bỏ; stream có khai báo trailer mà gửi `Proxy-Authorization` trong trailer bị từ chối; server HTTP/2 trả sớm status từ 300 trở lên thì phần body còn lại của request không được gửi tiếp.

## 8. Ghi flow

### File

- Mỗi flow là một dòng JSON. File chỉ được tạo khi có `capture.file`, sau khi đã nghe được cổng. Không mở được thì dừng.
- Quyền `0600` trên Linux và macOS; trên Windows ACL chỉ có user hiện tại, không kế thừa. Quyền được đặt ngay lúc tạo.
- File có sẵn, kể cả file đã xoay, được kiểm tra trước khi ghi tiếp. Dừng và báo lỗi, không tự sửa, nếu user khác có quyền, file thuộc user khác, hoặc không phải file thường (gồm symlink). SYSTEM và Administrators trên Windows không bị tính.
- File khóa `<file>.lock` ngăn hai proxy ghi cùng một file.
- Dòng tiếp theo làm file vượt `max_file_bytes` thì xoay: `flows.jsonl` thành `flows.jsonl.1`, `.1` thành `.2`, file cũ nhất bị xóa. Tổng dung lượng không vượt `max_file_bytes` × `max_files`. File thừa do giảm `max_files` không bị tự xóa, chỉ cảnh báo.

### Khi không ghi kịp hoặc ghi lỗi

- Traffic không bao giờ phải chờ việc ghi. Flow đang chạy và đang chờ ghi giữ tối đa 64 MiB.
- Vượt mức đó, đĩa lỗi hoặc đầy, hay không xoay được file: bỏ nguyên flow, không ghi dòng JSON dở dang. Sau lỗi đĩa, thử lại mỗi 30 giây.
- Cảnh báo kèm số flow đã bỏ, gộp lại tối đa một lần mỗi 30 giây, và in tổng số khi tắt chương trình.

### Nội dung

- Giữ tối đa `max_body_bytes` đầu tiên của mỗi chiều, đúng như trên đường truyền, không giải nén. `size` là dung lượng thật, `truncated` cho biết bản ghi bị cắt. Dữ liệu chuyển đi luôn đầy đủ.
- Văn bản UTF-8 ghi vào `body`, dữ liệu khác vào `body_base64`.
- `state` là `done`, `interrupted` (kèm `interrupted_by`: `client`, `server` hoặc `proxy`), `failed` (không có response) hoặc `open`. Flow chưa xong sau 10 giây được ghi trước một dòng `open` không có body; dòng cuối cùng `id` thay thế nó.
- `client_proto` và `server_proto` là giao thức thật ở mỗi phía, như `HTTP/2` hoặc `HTTP/1.1`. Không có `server_proto` nếu lỗi xảy ra trước khi biết giao thức. Với HTTP thường qua upstream `http://` hoặc `https://`, đây là giao thức của upstream. `v` vẫn là 1.
- Không ghi: header proxy đã xóa (trừ `Alt-Svc` của response, vẫn được ghi) hoặc `net/http` tự thêm, thứ tự header, trailer, request bị proxy từ chối trước khi gửi, gồm cả 421.
- Host khớp `passthrough` không bao giờ có trong file: tunnel không đi qua bộ ghi, và request HTTP thường hoặc đã giải mã không được ghi nếu host trong CONNECT, SNI, URL hoặc header `Host` khớp.
- `capture.hosts` so với host trong CONNECT, SNI và URL. Host không khớp vẫn được giải mã và chuyển tiếp bình thường.

### Che dữ liệu

- Che trước khi flow rời bộ nhớ. Dữ liệu chuyển đi không đổi.
- Luôn che `Authorization`, `Cookie`, `Set-Cookie`, `Proxy-Authorization`, cả hai chiều, không phân biệt hoa thường. Chỉ giữ loại xác thực (`Bearer`, `Basic`) và độ dài của giá trị.
- Luôn che các tham số query `access_token`, `refresh_token`, `id_token`, `token`, `api_key`, `apikey`, `key`, `secret`, `client_secret`, `password`, `passwd`, `code`, `sig`, `signature`, `X-Amz-Signature`, `X-Amz-Credential`, `X-Amz-Security-Token`, `X-Goog-Signature`, không phân biệt hoa thường, sau khi giải mã phần trăm. Áp dụng cho URL của request và URL trong `Referer`, `Location`, `Content-Location`, kể cả phần sau `#`.
- `user:pass@` trong các URL đó luôn bị che.
- **Không che**: body, path, và các header hay tham số khác. README phải ghi rõ điều này và cách hạn chế: `capture.hosts`, `max_body_bytes: 0`, `passthrough`.

### Lệnh xem

- `proxy flows list [-file F] [-host MẪU] [-n 50]` liệt kê, có path nhưng không có query.
- `proxy flows show [-file F] ID` in chi tiết với body đã giải nén (gzip, deflate, br, zstd). Tối đa 10 MiB sau giải nén, và báo khi bị cắt. Body nhị phân chỉ in loại và dung lượng.
- `flows show` in giao thức của hai phía. File ghi từ v0.1 không có thông tin này thì in `not recorded`.
- `proxy flows show -body request|response [-out FILE] ID` xuất nguyên body đã giải nén, tối đa 100 MiB và báo khi bị cắt. Không xuất ra terminal.
- Mọi ký tự điều khiển trong dữ liệu từ client và server được đổi thành dạng nhìn thấy được.

## 9. Cài đặt trên Ubuntu

- Đẩy tag `v*` thì Actions chạy test, thử cài đặt, rồi tạo Release gồm file chạy cho linux/amd64, linux/arm64 và `SHA256SUMS`. Chỉ job tạo Release có quyền `contents: write`, và job đó không chạy mã của repo. Tag có dấu `-` là bản thử, `install.sh` không tải bản này.
- `install.sh` kiểm tra SHA-256 trước khi thay đổi máy. Proxy chạy qua systemd bằng user hệ thống `goproxy`, chỉ ghi được vào `/var/lib/goproxy`.
- Mật khẩu của upstream nằm trong file thuộc root, quyền `0600`, và không hiện trên màn hình, trong log hay trong tham số dòng lệnh.
- Chạy lại `install.sh` là cập nhật: không hỏi lại, không đổi cấu hình, mật khẩu hay CA, kể cả với bản cài thủ công ở `/etc/goproxy` và `/var/lib/goproxy`. Lỗi thì quay lại trạng thái trước đó.
- `uninstall.sh` hỏi riêng trước khi xóa CA, flow, và cấu hình cùng mật khẩu. Mặc định là giữ.
- Hai script không cài CA vào hệ thống và không động tới dịch vụ hay file chạy không phải của goproxy-mitm.
- Actions thử cài mới, cập nhật và gỡ trên máy Ubuntu thật cho mỗi pull request.

## 10. Các mốc và tiêu chí xong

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
- Làm theo mục 8.
- Tải xuống và tải lên 1 GB qua HTTPS đã giải mã, có ghi flow, mà RAM không tăng theo kích thước file.
- Test chứng minh chuỗi bí mật trong header và query nhạy cảm không có trong file, và server vẫn nhận đủ.
- Test chứng minh nội dung của host `passthrough` không có trong file, kể cả khi đi bằng HTTP thường.
- Test chứng minh request vẫn thành công khi đĩa lỗi, đầy hoặc treo, và số flow bị bỏ được báo đúng.
- Test lệnh xem với body nén nhỏ bung ra rất lớn và với chuỗi ANSI escape.

**M4b. Xác thực client** (làm sau M5)
- Bổ sung trường cấu hình cho xác thực client (chốt khi lập kế hoạch mốc này).
- Chỉ khi bật xác thực client mới được nghe địa chỉ ngoài loopback.

**v0.2. HTTP/2 cho host được giải mã**
- Làm theo mục 4, 5 và phần HTTP/2 của mục 7. `go.mod` và `go.sum` không đổi.
- Test đủ bốn tổ hợp giao thức của client và server, qua mọi loại upstream.
- Test đếm số kết nối tới upstream với `reuse_connections` là `true` và `false`, và chứng minh hai client không dùng chung kết nối.
- Test chứng minh request không bị gửi lặp sau GOAWAY, REFUSED_STREAM, RST_STREAM và kết nối đứt.
- Test 421, giới hạn stream, header và tốc độ hủy. Server hủy 500 stream liên tiếp thì kết nối client không bị đóng.
- Test một stream nghẽn không chặn stream khác, trailer, gRPC, SSE, hủy từng stream và không rò goroutine.
- Test 1 GB mỗi chiều qua HTTP/2 mà RAM không tăng theo kích thước body.
- Test file flow ghi đúng giao thức và file v0.1 vẫn đọc được.
- Test `passthrough` không đổi: ClientHello tới server giống hệt từng byte.

Mọi mốc phải qua `go test -race ./...` và `go vet ./...`. Test dùng server và proxy giả chạy local, không phụ thuộc Internet.
