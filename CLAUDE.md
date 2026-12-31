# CLAUDE.md

HTTPS debugging proxy viết bằng Go, có giải mã TLS và upstream proxy.
Yêu cầu đầy đủ nằm trong `SPEC.md`. Đọc phần liên quan trước khi lập kế hoạch.

## Lệnh

- Build: `go build ./...`
- Test: `go test -race ./...`
- Một test: `go test -race -run TestName ./internal/upstream`
- Kiểm tra: `go vet ./...` và `gofmt -l .` (phải không in ra gì)
- Thử cài đặt (xóa goproxy trên máy, chỉ chạy trên máy dùng một lần): `scripts/build-release.sh dist && sudo GOPROXY_TEST_THIS_MACHINE=1 python3 test/install/test_install.py dist`

## Cấu trúc

- `cmd/proxy`: CLI, chỉ ghép các package
- `internal/config`: đọc và kiểm tra cấu hình
- `internal/ca`: tạo, lưu CA và cấp chứng chỉ cho từng host
- `internal/upstream`: chọn rule và mở kết nối; mọi kết nối ra ngoài phải đi qua đây
- `internal/proxy`: nhận client, CONNECT, giải mã TLS, chuyển tiếp HTTP
- `internal/capture`: ghi flow, che dữ liệu nhạy cảm, xoay file
- `internal/flowview`: đọc, giải nén và in flow cho lệnh `flows`
- `internal/private`: tạo, kiểm tra và khóa file chỉ user hiện tại đọc được
- `install.sh`, `uninstall.sh`: cài, cập nhật và gỡ trên Ubuntu

## Cách làm việc

- Làm từng mốc trong SPEC.md theo thứ tự. Không làm trước mốc sau.
- Lập kế hoạch và chờ duyệt trước khi sửa nhiều file.
- Viết test trước, chạy để thấy test fail, rồi mới code.
- Trước khi báo xong: chạy test, vet, gofmt và đưa output thật.
- Không sửa hoặc bỏ test để cho pass. Nếu test sai, giải thích và hỏi.
- SPEC.md mâu thuẫn hoặc thiếu thì hỏi, không tự đoán.
- Hỏi trước khi thêm dependency.

## Quy tắc bắt buộc

- Không gọi `net.Dial` hay dùng `http.DefaultTransport` ngoài `internal/upstream`.
- Upstream lỗi thì trả 502. Không bao giờ tự chuyển sang kết nối trực tiếp.
- Không đặt `InsecureSkipVerify: true`, trừ host nằm trong `insecure_hosts`.
- Không log private key, mật khẩu, hay `Proxy-Authorization`.
- Không commit file CA, key hoặc flow đã ghi, kể cả trong testdata. Test tự tạo khóa khi chạy.
- Không dùng `io.ReadAll` cho body của request/response đi qua proxy.
- Mỗi goroutine phải có đường thoát rõ ràng.
- Tunnel: khi một chiều kết thúc bình thường (EOF), gọi `CloseWrite` ở đầu kia và để chiều còn lại chạy tiếp. Sau half-close, đóng cả hai đầu nếu 60 giây không có dữ liệu; có dữ liệu thì tính lại từ đầu. Lỗi khác EOF thì đóng cả hai đầu ngay. Timeout này phải chỉnh được trong test.
- Bọc lỗi bằng `%w` và ghi rõ lỗi ở chặng nào: client, upstream hay server.
