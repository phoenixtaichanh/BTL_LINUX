# 11 - Giao diện đồ hoạ (GUI)

Giao diện đồ hoạ là một ứng dụng web nhỏ được phục vụ bởi chính dự án.
Nó điều khiển **đúng những module lõi** mà công cụ dòng lệnh `btl` điều khiển,
nên chính sách host key và ràng buộc đường dẫn là như nhau.

## 1. Vì sao chọn kiến trúc này

| Yêu cầu của đề tài | Cách đáp ứng |
| --- | --- |
| Chạy được trên Ubuntu VM | Chỉ dùng thư viện chuẩn của Python, không cần cài web server |
| Chạy được trên Windows | Không phụ thuộc thư viện riêng cho hệ điều hành |
| Không thêm dependency mới | `http.server`, `json`, `threading` đều có sẵn |
| Dễ bảo vệ | Giao diện chỉ lắng nghe trên `127.0.0.1` mặc định |

Bố cục mã nguồn:

```
btl/gui/
    service.py    tầng nghiệp vụ, dùng chung với dòng lệnh
    api.py        bộ điều phối JSON
    server.py     lớp HTTP
    web/
        index.html   giao diện
        style.css    giao diện
        app.js       logic phía trình duyệt
```

Nguyên tắc quan trọng: tầng `service.py` **không** chứa khái niệm HTTP nào.
Cùng một tầng đó được CLI và GUI dùng chung, nên không thể xảy ra tình
huống GUI cho phép điều mà CLI đã chặn.

## 2. Chạy giao diện

### 2.1. Trên máy trạm Windows

```powershell
cd d:\BTL_Linux
.venv\Scripts\activate
btl gui --open
```

Mở trình duyệt tại `http://127.0.0.1:8765/`.

### 2.2. Trên máy chủ Ubuntu

```bash
cd ~/btl-project
source ~/btl-venv/bin/activate
btl gui --host 0.0.0.0 --port 8765
```

Khi đó giao diện nằm ở `http://192.168.118.128:8765/`.

**Phải mở cổng trong tường lửa**, vì `ufw` mặc định chặn mọi thứ ngoài
cổng SSH:

```bash
sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp
```

Chỉ cho phép mạng quản lý, không mở cho mọi nơi. Giao diện nhận mật khẩu
và có thể chạy lệnh trên máy chủ, nên không được phép ai cũng truy cập
vào.

### 2.3. Chạy nền trên Ubuntu

Script `scripts/start-gui.sh` khởi động giao diện tách rời khỏi shell:

```bash
bash ~/btl-project/scripts/start-gui.sh
cat /tmp/btl-gui.log      # xem nhật ký
```

Dừng:

```bash
kill "$(cat /tmp/btl-gui.pid)"
```

## 3. Các tab của giao diện

| Tab | Chức năng | Tương đương dòng lệnh |
| --- | --- | --- |
| Kết nối | Mở và đóng phiên SSH | `btl ssh` |
| Terminal | Chạy lệnh từ xa | `btl ssh <host> <lệnh>` |
| Quản lý tệp | Duyệt, tải lên, tải xuống qua SFTP và SCP | `btl sftp`, `btl scp` |
| Kiểm tra bảo mật | So cấu hình `sshd -T` với baseline | `btl audit` |
| Host Keys | Xem, thêm, xoá host key tin cậy | `btl hostkey` |
| Cấu hình | Kết xuất tệp cấu hình, không thay đổi gì | `btl render` |
| Triển khai | Xem trước và áp dụng cấu hình tăng cường | `btl provision` |
| Nhật ký | Nhật ký hoạt động của giao diện | `--log-file` |

## 4. Kết nối lần đầu

Bước 1. Tạo khóa trên máy chủ (nếu máy chủ cần tự kết nối tới chính nó):

```bash
ssh-keygen -t ed25519 -N '' -f ~/.ssh/id_ed25519
cat ~/.ssh/id_ed25519.pub >> ~/.ssh/authorized_keys
sort -u ~/.ssh/authorized_keys -o ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys
```

Bước 2. Tin cậy host key của máy chủ:

```bash
ssh-keyscan -H 192.168.118.128 >> ~/.ssh/known_hosts
```

Bước 3. Điền vào tab **Kết nối**:

| Trường | Giá trị |
| --- | --- |
| Địa chỉ máy chủ | `192.168.118.128` |
| Cổng | `22` |
| Tài khoản | `tuananh` |
| Cách xác thực | Khóa công khai |
| Đường dẫn khóa riêng | `~/.ssh/id_ed25519` |

Đường dẫn khóa và `known_hosts` được điền sẵn theo vị trí thông thường
của OpenSSH, nên thường không phải gõ.

## 5. Tính năng đáng chú ý

### 5.1. Duyệt tệp từ xa

Tab **Quản lý tệp** liệt kê thư mục trên máy chủ. Nhấp vào tên thư mục
để đi vào bên trong, nút **Lên** để quay lại thư mục cha.

Trường **Virtual root** giới hạn mọi đường dẫn vào một thư mục cụ thể:

```
/opt/sftp-jails/btlsftp
```

Đây là cùng cơ chế chống thoát khỏi jail mà module SFTP dùng. Thử truy
cập `../../etc/passwd` sẽ bị từ chối, dù máy chủ có trả lời rác.

### 5.2. Kiểm tra bảo mật

Tab **Kiểm tra bảo mật** đọc cấu hình hiệu lực bằng `sshd -T` trên máy
chủ, rồi so sánh từng chỉ thị với baseline trong
`btl/security/sshd_config.py`.

Mỗi chỉ thị được đánh dấu:

| Nhãn | Ý nghĩa |
| --- | --- |
| Đạt | Giá trị khớp baseline |
| Yếu | Có giá trị nhưng không đủ chặt |
| Thiếu | Chỉ thị không có trong cấu hình hiệu lực |

### 5.3. Xem trước kế hoạch triển khai

Tab **Triển khai** có hai nút:

- **Xem trước kế hoạch** — dựng toàn bộ tệp cấu hình và script mà không
  thay đổi gì trên máy chủ. Nên xem trước luôn.
- **Áp dụng lên máy chủ** — chạy thật. Yêu cầu xác nhận.

Thứ tự các bước khi áp dụng:

1. Cài đặt gói (`openssh-server`, `fail2ban`, `ufw`, `auditd`).
2. Tạo tài khoản quản trị và tài khoản SFTP, cài khóa công khai.
3. Ghi tệp cấu hình vào `/etc/ssh/sshd_config.d/`.
4. Kiểm tra cấu hình bằng `sshd -t` rồi nạp lại dịch vụ.
5. Áp dụng tường lửa **sau cùng**.

Bước 5 phải sau cùng vì chính sách mặc định của `ufw` là chặn mọi
kết nối đến. Bật tường lửa trước khi có quy tắc SSH sẽ khóa chính người
quản trị ra khỏi máy.

## 6. Cổng và bảo mật của giao diện

Giao diện không có cơ chế đăng nhập riêng. Vì vậy:

- Mặc định chỉ lắng nghe trên `127.0.0.1`.
- Khi buộc phải lắng nghe ở địa chỉ khác (`0.0.0.0`), phải chặn bằng
  `ufw` và chỉ cho phép mạng quản lý.
- Giao diện chạy trong bộ nhớ của tiến trình Python, không lưu mật khẩu
  xuống đĩa. Mật khẩu sudo và mật khẩu đăng nhập chỉ tồn tại trong
  thời gian của phiên.
- Mọi đường dẫn tệp tĩnh đều được kiểm tra để không thoát khỏi thư mục
  giao diện, nên yêu cầu kiểu `/static/../../etc/passwd` bị từ chối.

## 7. Gỡ lỗi

| Hiện tượng | Nguyên nhân | Cách xử lý |
| --- | --- | --- |
| Trang trắng, console không có gì | Tệp `.js` bị phục vụ sai kiểu | Kiểm tra `Content-Type` phải là `text/javascript` |
| "not connected; open a connection first" | Chưa mở phiên | Bấm **Kết nối** ở tab đầu tiên |
| "unknown host key" | Host key chưa được tin cậy | `ssh-keyscan -H <host> >> ~/.ssh/known_hosts` |
| Không kết nối được từ máy trạm | `ufw` chặn cổng | `sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp` |
| "port already in use" | Còn tiến trình cũ | `kill "$(cat /tmp/btl-gui.pid)"` |

Nhật ký chi tiết nằm trong tab **Nhật ký** của giao diện, hoặc trong
`/tmp/btl-gui.log` khi chạy nền trên Ubuntu.

## 8. Kiểm thử tự động

```bash
python -m pytest tests/test_gui.py tests/test_hostkeys.py -q
```

Các kiểm thử này không cần trình duyệt: lớp HTTP được gọi bằng các yêu
cầu HTTP thật trên địa chỉ loopback, và tầng nghiệp vụ được kiểm thử
với các cài đặt giả.
