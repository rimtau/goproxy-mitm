# Bảo mật

*English: please report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/rimtau/goproxy-mitm/security/advisories/new), not in a public issue. Never attach your CA private key (`ca-key.pem`) or unreviewed flow files. Reports in English are welcome.*

## Báo lỗi bảo mật

**Đừng mở issue, pull request hay thảo luận công khai cho lỗi bảo mật.**

1. Mở [trang báo lỗi riêng tư](https://github.com/rimtau/goproxy-mitm/security/advisories/new), hoặc vào tab **Security** của kho rồi bấm **Report a vulnerability**. Cần đăng nhập GitHub. Chỉ bạn, người quản lý kho và những người được mời vào báo cáo xem được nội dung.
2. Ghi rõ:
   - commit hoặc phiên bản đang dùng, hệ điều hành;
   - các bước để tái hiện, tốt nhất là với server giả hoặc `example.com`;
   - kẻ tấn công làm được gì, và cần có sẵn quyền gì.
3. Trước khi gửi, bỏ mọi [dữ liệu không được chia sẻ](#không-chia-sẻ-những-file-này).

Nếu không thấy nút báo lỗi, hãy mở một issue chỉ để xin cách liên hệ riêng, không kèm chi tiết nào về lỗi.

Xin giữ kín chi tiết cho tới khi có bản sửa. Lỗi được sửa trên bản mới nhất của nhánh `main`; các bản cũ hơn không được sửa riêng.

## Không chia sẻ những file này

Không gửi các file dưới đây cho bất kỳ ai, kể cả trong báo cáo lỗi riêng tư, issue, ảnh chụp màn hình hay khi nhờ hỗ trợ. Người sửa lỗi không bao giờ cần chúng.

### Private key của CA (`ca-key.pem`)

> [!CAUTION]
> Ai có file này đều có thể giả mạo mọi trang web với các thiết bị đã cài CA của bạn, và đọc được mật khẩu gửi tới đó.

File nằm trong thư mục CA, xem vị trí ở mục [Gỡ CA](README.md#gỡ-ca). Không chép nó sang máy khác, không commit, không đưa vào bản sao lưu hay thư mục đồng bộ mà người khác đọc được. Cần cài CA lên thiết bị khác thì chỉ dùng chứng chỉ từ `proxy ca export`, vì file đó không chứa private key.

### File flow (`flows.jsonl`, `flows.jsonl.1`...)

> [!CAUTION]
> Body được ghi nguyên văn, gồm cả mật khẩu trong form đăng nhập, token và dữ liệu cá nhân.

Proxy chỉ che một số header và tham số query; path, body và các trường khác thì không. Xem [Body không được che](README.md#body-không-được-che). Output của `proxy flows show` cũng chứa những dữ liệu này. Khi báo lỗi, hãy tự viết lại một request tối thiểu với dữ liệu giả.

### Thông tin đăng nhập upstream

Không gửi user và mật khẩu của upstream proxy, hay file chứa chúng. Khi gửi cấu hình, hãy thay cả địa chỉ upstream và tên host nội bộ.

## Nếu đã lỡ để lộ

**Private key của CA:** xóa file đã gửi là không đủ. Hãy coi CA đó là đã mất:

1. Gỡ CA khỏi **mọi** thiết bị đã cài, rồi xóa thư mục CA, theo mục [Gỡ CA](README.md#gỡ-ca).
2. Chạy lại proxy để tạo CA mới, rồi cài CA mới.
3. Đổi mật khẩu của các tài khoản đã dùng trên những thiết bị đó, nếu nghi có người đã lợi dụng key.

**File flow:** đăng xuất các phiên, thu hồi token và đổi mật khẩu có trong file.

**Mật khẩu upstream:** đổi mật khẩu đó với nhà cung cấp proxy.
