# 12 - Kịch bản giới thiệu dự án (tiếng Việt)

> Tài liệu này là kịch bản trình bày và kiểm thử dự án **BTL - Cấu hình dịch vụ
> mạng an toàn với SCP, SFTP và SSH**. Mỗi mục gồm: mở bằng lệnh nào, thấy gì,
> và cách chứng minh chức năng đó hoạt động thật.

## 1. Dự án làm gì

Bộ công cụ `btl` (Python) gồm ba phần gắn chặt với nhau:

1. **Hardening máy chủ Ubuntu**: sinh cấu hình `sshd` chỉ cho phép xác thực
   bằng khoá công khai, chặn root, giới hạn nhóm tài khoản, giới hạn số lần
   thử; kèm fail2ban, ufw, auditd và jail SFTP.
2. **SCP/SFTP an toàn**: hiện thực giao thức SCP (codec thuần + client/server)
   và lớp SFTP client có virtual root, chống path traversal và symlink escape.
3. **Giao diện**: dòng lệnh `btl` (8 lệnh con) và giao diện web đồ hoạ, cả hai
   dùng chung tầng nghiệp vụ.

Kiến trúc:

```
máy trạm (Windows/Linux)                      máy chủ Ubuntu (VMware)
┌───────────────────────────┐                ┌──────────────────────────────┐
│ btl CLI ─┐                │   SSH/SFTP     │ sshd (hardened drop-in)      │
│ btl GUI ─┴─▶ service.py   │ ─────────────▶ │ fail2ban · ufw · auditd      │
│            hostkeys/paths │               │ SFTP jail /opt/sftp-jails/*  │
└───────────────────────────┘                └──────────────────────────────┘
```

## 2. Cài đặt để mở dự án

### 2.1. Trên máy chủ Ubuntu (VMware)

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip openssh-server fail2ban ufw auditd

cd ~/btl-project
python3 -m venv ~/btl-venv
source ~/btl-venv/bin/activate
pip install -r requirements.txt
pip install -e .
btl --version            # btl 1.0.0
```

### 2.2. Trên máy trạm Windows

```powershell
cd D:\BTL_Linux
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
btl --version
```

### 2.3. Mở mã nguồn

| Cần xem gì | Mở tệp |
| --- | --- |
| Điểm vào dòng lệnh | `btl/cli.py` |
| Codec SCP thuần | `btl/scp/protocol.py` |
| Client/server SCP | `btl/scp/client.py` |
| SFTP client + server | `btl/sftp/client.py`, `btl/sftp/server.py` |
| Xác minh host key | `btl/ssh/hostkeys.py` |
| Kết nối SSH | `btl/ssh/connection.py` |
| Sinh cấu hình hardening | `btl/security/sshd_config.py`, `defense.py` |
| Kiểm định đối chiếu baseline | `btl/security/validate.py` |
| Provisioning | `btl/provision/provisioner.py` |
| Giao diện web | `btl/gui/` (`service.py`, `api.py`, `server.py`, `web/`) |
| Test | `tests/` |

## 3. Chuẩn bị biến cho gọn

```bash
H=192.168.118.128                  # địa chỉ máy ảo
A="--user tuananh --identity ~/.ssh/id_ed25519 --passphrase 1234 \
   --known-hosts ~/.ssh/known_hosts"
```

`btl` tự mở rộng `~` và `$VAR` bên trong biến, nên hai cách viết này tương đương.

## 4. Chức năng 1 - Unit test (không cần máy chủ)

```bash
python -m pytest -q                       # 286 passed
python -m pytest tests/test_scp_protocol.py -v
python -m pytest tests/test_paths.py -v
python -m pytest -k "collision" -v         # lỗi tải về ghi đè tệp nguồn
```

**Chứng minh gì:** codec SCP, ràng buộc đường dẫn, known_hosts, sinh cấu hình,
CLI và GUI đều đúng mà không cần mạng.

## 5. Chức năng 2 - Render cấu hình (không đổi gì trên máy chủ)

```bash
btl render sshd --port 22
btl render sshd-sftp --sftp-users ftpsvc
btl render fail2ban
btl render firewall
btl render audit
```

**Xem gì:** `PermitRootLogin no`, `PasswordAuthentication no`,
`AllowGroups sshusers`, `MaxAuthTries 3`, `AllowTcpForwarding no`, danh sách
`Ciphers`/`MACs`, và khối `Match User ftpsvc` với `ChrootDirectory`.

## 6. Chức năng 3 - Quản lý host key

```bash
btl hostkey list
btl hostkey add $H
btl hostkey list
btl hostkey remove $H
btl hostkey add $H                       # thêm lại
```

**Kịch bản tấn công MITM:** xoá host key rồi thử kết nối:

```bash
btl hostkey remove $H
btl ssh $A $H hostname
# error: unknown host key for 192.168.118.128 (ssh-ed25519 SHA256:...).
# Verify the fingerprint out of band, then add it with `btl hostkey add`.
btl hostkey add $H
btl ssh $A $H hostname                    # lại chạy được
```

**Chứng minh gì:** dự án **không** tin host key lạ; phải xác minh fingerprint
qua kênh khác (console VMware) trước khi thêm.

## 7. Chức năng 4 - SSH từ xa

```bash
btl ssh $A $H "hostname; whoami; uptime"
btl ssh $A $H --info
```

`--info` in ra cipher, MAC, KEX, loại host key đang dùng thật.

## 8. Chức năng 5 - SCP

Thứ tự tham số luôn là `<host> <cục bộ> <từ xa>`; `--download` đảo chiều dữ liệu
chứ không đảo tham số.

```bash
mkdir -p ~/lab && echo "xinchao $(date)" > ~/lab/a.txt

# tải lên
btl scp $A $H ~/lab/a.txt /tmp/a-remote.txt
btl ssh $A $H "cat /tmp/a-remote.txt; ls -l /tmp/a-remote.txt"

# tải về
btl scp $A $H --download ~/lab/a-back.txt $H:/tmp/a-remote.txt
diff ~/lab/a.txt ~/lab/a-back.txt && echo "khớp từng byte"

# thư mục đệ quy
btl scp -r $A $H ./tests /tmp/tests-remote
btl ssh $A $H "find /tmp/tests-remote -type f | wc -l"

# giữ thời gian sửa đổi
btl scp $A $H --preserve-times ~/lab/a.txt /tmp/a-times.txt
btl ssh $A $H "stat -c %y /tmp/a-times.txt"
```

**Tương thích với OpenSSH:** tệp do `btl` tải lên đọc được bằng `scp` hệ thống
và ngược lại:

```bash
btl ssh $A $H "scp /tmp/a-remote.txt /tmp/a-from-system.txt"
btl ssh $A $H "md5sum /tmp/a-remote.txt /tmp/a-from-system.txt"
```

**Xử lý lỗi:** tải một tệp không tồn tại phải báo lỗi rõ ràng, không tạo tệp rỗng:

```bash
btl scp $A $H --download ~/lab/khong-co.txt $H:/tmp/khong-ton-tai.txt
# error: peer reported a warning: scp: /tmp/khong-ton-tai.txt: No such file or directory
```

## 9. Chức năng 6 - SFTP có virtual root

```bash
# liệt kê
btl sftp $A $H --root /tmp --path /

# tải lên / tải về (thứ tự: host CỤC BỘ TỪ XA)
btl sftp $A $H --root /tmp --upload   ~/lab/a.txt /a-sftp.txt
btl sftp $A $H --root /tmp --download ~/lab/a-sftp.txt /a-sftp.txt
diff ~/lab/a.txt ~/lab/a-sftp.txt && echo "khớp từng byte"
```

**Chứng minh lớp phòng thủ** (mọi lệnh dưới đây phải bị từ chối):

```bash
btl sftp $A $H --root /tmp --path /../etc/passwd
btl sftp $A $H --root /tmp --path /../../root
# error: path '/../etc/passwd' contains a parent directory reference
```

**Jail của tài khoản SFTP** (nếu đã provision):

```bash
btl sftp --user ftpsvc --identity ~/.ssh/id_ed25519_sftp --passphrase 1234 \
         --known-hosts ~/.ssh/known_hosts $H --path /
# thấy /upload, KHÔNG thấy /etc
```

## 10. Chức năng 7 - Kiểm định bảo mật

```bash
btl audit $A $H --sudo-password netlab123
# Checked 18 directives: 18 compliant, 0 weak, 0 missing.

btl audit $A $H --sudo-password netlab123 --json | head -20
btl audit --sudo-password netlab123        # chạy ngay trên máy chủ
```

**Kịch bản chứng minh audit thật sự phát hiện vấn đề** (nhớ phục hồi):

```bash
btl ssh $A $H "sudo sed -i 's/^MaxAuthTries 3/MaxAuthTries 10/' \
    /etc/ssh/sshd_config.d/00-btl-hardening.conf"
btl audit $A $H --sudo-password netlab123
# ... 1 weak ...   (maxauthtries: expected 3, actual 10)

btl ssh $A $H "sudo sed -i 's/^MaxAuthTries 10/MaxAuthTries 3/' \
    /etc/ssh/sshd_config.d/00-btl-hardening.conf"
btl audit $A $H --sudo-password netlab123     # lại 18/18
```

## 11. Chức năng 8 - Provisioning

```bash
# 1) xem trước
btl provision --host $H --user tuananh \
  --identity ~/.ssh/id_ed25519 --passphrase 1234 --sudo-password netlab123 \
  --admin-users btladmin --sftp-users ftpsvc \
  --admin-public-key ~/.ssh/id_ed25519.pub \
  --sftp-public-key ~/.ssh/id_ed25519_sftp.pub \
  --fail2ban-ignore 192.168.118.0/24 --dry-run

# 2) áp dụng thật (bỏ --dry-run)
btl provision --host $H --user tuananh \
  --identity ~/.ssh/id_ed25519 --passphrase 1234 --sudo-password netlab123 \
  --admin-users btladmin --sftp-users ftpsvc \
  --admin-public-key ~/.ssh/id_ed25519.pub \
  --sftp-public-key ~/.ssh/id_ed25519_sftp.pub \
  --fail2ban-ignore 192.168.118.0/24

# 3) chạy lại lần nữa để chứng minh idempotent
for f in ~/.ssh/authorized_keys /home/btladmin/.ssh/authorized_keys; do
    echo -n "$f: "; sudo grep -c ssh-ed25519 $f
done
```

**Kiểm chứng sau provisioning:**

```bash
btl audit $A $H --sudo-password netlab123
btl ssh $A $H "sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|allowgroups|maxauthtries|allowtcpforwarding)'"
btl ssh $A $H "sudo fail2ban-client status sshd"
btl ssh $A $H "sudo ufw status verbose"
btl ssh $A $H "ls -ld /opt/sftp-jails/ftpsvc /opt/sftp-jails/ftpsvc/upload"
```

> **Giữ một phiên console VMware mở** trong khi provision: lệnh này tắt xác
> thực mật khẩu và khoá mật khẩu tài khoản quản trị.

## 12. Chức năng 9 - Bộ test E2E tích hợp

Bộ test gọi `ssh`/`scp`/`sftp` hệ thống nên khoá **không được có passphrase**
(hoặc phải nạp vào `ssh-agent`):

```bash
# cách 1: ssh-agent
eval $(ssh-agent -s)
ssh-add ~/.ssh/id_ed25519

# cách 2: khoá riêng cho test
ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519_test -C btl-test
cat ~/.ssh/id_ed25519_test.pub >> ~/.ssh/authorized_keys

cd ~/btl-project
./scripts/test-e2e.sh $H tuananh ~/.ssh/id_ed25519_test
```

Kết quả mong đợi:

```
 passed: 38   failed: 0
```

8 nhóm kiểm tra: kết nối/xác thực · kiểm soát truy cập · hardening ·
SCP (hệ thống **và** codec của dự án) · SFTP · jail · phòng thủ nhiều lớp · dọn dẹp.

## 13. Chức năng 10 - Giao diện đồ hoạ (kịch bản kiểm thử chi tiết)

### 13.1. Khởi động

```bash
# trên máy chủ Ubuntu
sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp
source ~/btl-venv/bin/activate
btl gui --host 0.0.0.0 --port 8765
```

Hoặc chạy nền: `bash ~/btl-project/scripts/start-gui.sh`, xem log ở
`/tmp/btl-gui.log`, dừng bằng `kill "$(cat /tmp/btl-gui.pid)"`.

Trên máy trạm Windows chỉ cần `btl gui --open` (mặc định nghe `127.0.0.1`).

Chuẩn bị trước khi test:

```bash
# trên máy chủ: tạo dữ liệu mẫu
mkdir -p /tmp/guitest && echo "noi dung mau $(date)" > /tmp/guitest/mau.txt
ls ~/.ssh/*.pub            # cần ít nhất một khóa công khai cho tab Host Keys
```

Mở `http://192.168.118.128:8765/`. Thanh trên cùng phải hiện `Chưa kết nối`,
và khung Nhật ký ghi `Giao diện đã sẵn sàng`.

### 13.2. Tab 1 - Kết nối

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Bấm **Kết nối** khi để trống ô địa chỉ | Toast đỏ `the server address must not be empty` |
| 2 | Chọn cách xác thực **Khóa công khai**, xoá ô khóa riêng, bấm **Kết nối** | Toast đỏ `a private key file is required for key authentication` |
| 3 | Đổi sang **Mật khẩu** | Khối "Đường dẫn khóa riêng" ẩn đi, ô mật khẩu hiện ra |
| 4 | Đổi lại **Khóa công khai**, nhập host `192.168.118.128`, user `tuananh`, khóa `~/.ssh/id_ed25519`, passphrase `1234`, mật khẩu sudo `netlab123` | — |
| 5 | Bấm **Kết nối** | Nút đổi thành `Đang kết nối...`, sau đó chấm xanh và `tuananh@192.168.118.128:22`; toast xanh |
| 6 | Nhập sai passphrase rồi kết nối lại | Toast đỏ báo lỗi mật khẩu khóa, không có chấm xanh |
| 7 | Bấm **Ngắt kết nối** | Quay về `Chưa kết nối`, nút ngắt biến mất |

**Kiểm tra riêng chính sách host key** (điểm nhấn bảo mật của dự án):

```bash
# trên máy chạy giao diện
btl hostkey remove 192.168.118.128
```

Rồi bấm **Kết nối** lại: phải bị từ chối với thông báo `unknown host key for
192.168.118.128`. Chỉ khi tick **Tự động chấp nhận host key lạ** hoặc thêm lại
host key thì mới kết nối được. Nhớ bỏ tick sau khi thử.

### 13.3. Tab 2 - Terminal

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Chạy `uname -a` | Output hiện trong khung đen, dòng `[exit 0]`, trạng thái xanh `Thành công` |
| 2 | Bấm chip `whoami` | Chạy ngay, ra `tuananh` |
| 3 | Chạy `ls /khong-ton-tai` | `[stderr]` hiện lỗi, `[exit 2]`, trạng thái đỏ |
| 4 | Bấm chip `sshd -T` | Cần mật khẩu sudo đã nhập ở tab Kết nối; nếu thiếu thì thấy lỗi sudo trong output |
| 5 | Bấm **Thông tin máy chủ** | JSON gồm cipher, MAC, KEX, loại host key đang dùng |
| 6 | Bấm **Ngắt kết nối** rồi chạy lại `uname -a` | Toast đỏ `not connected; open a connection first` |

### 13.4. Tab 3 - Quản lý tệp (SFTP)

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Để trống virtual root, nhập `/tmp/guitest`, bấm **Liệt kê** | Bảng hiện `mau.txt`, quyền, kích thước, loại `tệp` |
| 2 | Nhấp vào tên một thư mục con | Đường dẫn tự đổi và danh sách được tải lại |
| 3 | Bấm **Lên** | Quay về thư mục cha |
| 4 | Nhập virtual root `/tmp`, đường dẫn `/`, bấm **Liệt kê** | Vẫn duyệt được, nhưng mọi đường dẫn bị giới hạn trong `/tmp` |
| 5 | Với root `/tmp`, nhập đường dẫn `/../etc/passwd`, bấm **Liệt kê** | Toast đỏ từ chối (parent directory reference) - **đây là điểm phải chứng minh** |
| 6 | Đích `/tmp/guitest/up.txt`, chọn một tệp nhỏ ở `fUpLocal`, bấm **Tải lên** | Toast xanh; kiểm tra bằng `ls -l /tmp/guitest/up.txt` trên máy chủ |
| 7 | Nguồn `/tmp/guitest/up.txt`, đích `/tmp/guitest/down.txt`, bấm **Tải xuống** | Toast xanh; tệp nằm trên **máy chạy giao diện** (máy chủ), kiểm tra bằng `diff` ở đó |
| 8 | Ngắt kết nối rồi bấm **Liệt kê** | Toast đỏ `not connected; open a connection first` |

### 13.5. Tab 3 - Quản lý tệp (SCP)

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Tải lên: cục bộ `/tmp/guitest/mau.txt` → từ xa `/tmp/guitest/scp.txt` | Toast xanh, tệp xuất hiện trên máy chủ |
| 2 | Tải xuống: từ xa `/tmp/guitest/scp.txt` → cục bộ `/tmp/guitest/scp-back.txt` | Toast xanh, `diff` hai tệp khớp |
| 3 | Tick **Đệ quy**, tải lên một thư mục nhỏ | Cả cây thư mục được chép |
| 4 | Tick **Giữ thời gian sửa**, so `stat -c %y` hai bên | Thời gian giữ nguyên |
| 5 | Tải xuống một đường dẫn không tồn tại | Toast đỏ nêu đúng lỗi của máy chủ, không tạo tệp rỗng |

### 13.6. Tab 4 - Kiểm tra bảo mật

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Bấm **Máy chủ từ xa** | Ba viên tổng hợp (Tuân thủ/Yếu/Thiếu), bảng 18 chỉ thị, trạng thái xanh khi đủ |
| 2 | Trên máy chủ, sửa `MaxAuthTries` thành `10` trong `/etc/ssh/sshd_config.d/00-btl-hardening.conf` rồi bấm lại | Dòng `maxauthtries` chuyển sang nhãn đỏ **Yếu**, viên "Yếu" = 1 |
| 3 | Phục hồi giá trị `3` và bấm lại | Trở về toàn bộ Đạt |
| 4 | Bấm **Máy cục bộ** khi giao diện chạy trên Windows | Toast đỏ (`sshd -T` không tồn tại) - đây là hạn chế đã biết, xem 13.10 |

### 13.7. Tab 5 - Host Keys

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Bấm **Danh sách** | Bảng hiện máy chủ, loại khóa, vân tay SHA256 |
| 2 | Nhập host `192.168.118.128`, tệp `~/.ssh/id_ed25519.pub`, bấm **Thêm** (thử khi đã xoá trước) | Toast xanh kèm vân tay; bảng tự tải lại |
| 3 | Bấm **Xóa** với host đó | Toast `Đã xóa n host key` |
| 4 | Bấm **Xóa** lần nữa | Toast báo đã xóa 0 host key |

Lưu ý: ô "tệp .pub" đọc trên **máy chạy giao diện**, không phải trên máy chủ SSH.

### 13.8. Tab 6 - Cấu hình

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Chọn `sshd_config (hardening)`, bấm **Kết xuất** | `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3`... |
| 2 | Chọn `sshd Match block cho SFTP`, nhập tài khoản `ftpsvc`, bấm **Kết xuất** | Khối `Match User ftpsvc` với `ChrootDirectory` |
| 3 | Đổi cổng sang `2222` và kết xuất `sshd` | `Port 2222` xuất hiện trong nội dung |
| 4 | Chọn lần lượt `fail2ban`, `ufw script`, `auditd rules` | Mỗi loại ra nội dung tương ứng |
| 5 | Bấm **Sao chép** | Toast xanh khi mở ở `localhost`/HTTPS; xem 13.10 khi mở bằng IP qua HTTP |

### 13.9. Tab 7 - Triển khai và Tab 8 - Nhật ký

| Bước | Thao tác | Kết quả mong đợi |
| --- | --- | --- |
| 1 | Nhập nhóm `sshusers`, tài khoản quản trị `btladmin`, tài khoản SFTP `ftpsvc`, khóa `.pub`, ignore `192.168.118.0/24` | — |
| 2 | Bấm **Xem trước kế hoạch** | Các khối `<details>` cho từng tệp cấu hình + `admin script`, `sftp script`, `install script`, `apply script`; toast `Đã dựng kế hoạch, chưa thay đổi gì` |
| 3 | Kiểm tra trên máy chủ: `ls /etc/ssh/sshd_config.d/` và `id btladmin` | **Không có gì thay đổi** - đây là điều phải chứng minh |
| 4 | Nhập một khóa `.pub` không tồn tại rồi xem trước | Toast đỏ `could not read the public key ...` |
| 5 | Bấm **Áp dụng lên máy chủ** rồi **Huỷ** trong hộp xác nhận | Không có gì xảy ra |
| 6 | (Tuỳ chọn, có rủi ro) Bấm **Áp dụng** và xác nhận | Danh sách bước có thứ tự, bước tường lửa **sau cùng**; sau đó tab Kiểm tra bảo mật phải Đạt |
| 7 | Tab **Nhật ký**: bấm **Xóa nhật ký** | Khung nhật ký trống |

### 13.10. Chức năng GUI KHÔNG kiểm thử được

Bảng dưới đây là những thứ **không thể** chứng minh qua giao diện trình duyệt,
kèm lý do và cách kiểm tra thay thế.

| # | Chức năng | Vì sao không test được qua GUI | Cách kiểm tra thay thế |
| --- | --- | --- | --- |
| 1 | **Resume khi tải lên** | Checkbox `Tiếp tục (resume)` ở khung tải lên có trong HTML nhưng `app.js` không đọc giá trị đó; tệp được gửi qua `sftp_upload_inline`, và action này không có tham số `resume` | `btl sftp --upload --resume`, hoặc gọi API `sftp_upload` (có resume) bằng script; đã có unit test |
| 2 | **Xem trước nội dung tệp** | API có `sftp_read` nhưng giao diện **không có nút nào** gọi tới | Gọi `POST /api/sftp_read` bằng `curl`, hoặc dùng CLI đọc tệp qua SFTP |
| 3 | **Tải lên theo đường dẫn cục bộ trên máy chạy GUI** | API có `sftp_upload` (nhận `local_path`) nhưng giao diện luôn dùng `sftp_upload_inline` với byte từ trình duyệt | Gọi API bằng `curl`/script (đã có unit test) |
| 4 | **Tải xuống về máy người dùng** | Nút "Tải về"/"Tải xuống" ghi tệp trên **máy đang chạy giao diện** (`local_path` là đường dẫn phía server), không đẩy tệp về trình duyệt. Cờ `--downloads-dir` được khai báo nhưng **không dùng ở đâu** | Kiểm tra tệp trên máy chủ, hoặc dùng `btl sftp --download` từ máy trạm |
| 5 | **Resume khi tải xuống qua hộp thoại** | Có `resume` trong form tải xuống, nhưng nút "Tải về" trong bảng danh sách tệp không truyền cờ này | Dùng form tải xuống (có tick) thay vì nút trong bảng |
| 6 | **Host key ở cổng khác 22** | Form Host Keys không có trường cổng, API luôn nhận mặc định 22 | `btl hostkey add host --port 2222` |
| 7 | **Kiểm tra bảo mật cục bộ trên Windows** | `sshd` không tồn tại trên Windows nên `sshd -T` thất bại; chỉ chạy được trên Linux có sshd | Chạy giao diện trên máy chủ Ubuntu rồi bấm **Máy cục bộ** |
| 8 | **Sao chép clipboard khi truy cập qua IP** | `navigator.clipboard` chỉ có trong secure context (HTTPS hoặc localhost); mở `http://192.168.118.128:8765` thì nút Sao chép báo lỗi | Mở `http://127.0.0.1:8765` trên chính máy chủ, hoặc dùng HTTPS |
| 9 | **Đăng nhập / phân quyền của GUI** | Giao diện **không có** cơ chế đăng nhập hay HTTPS, nên không có gì để test; bảo vệ chỉ dựa vào bind `127.0.0.1` và ufw | Kiểm tra bằng `ufw status` và tham số `--host` |
| 10 | **Upload tệp lớn** | Giới hạn `MAX_INLINE_BYTES` = 32 MB và `MAX_BODY_BYTES` = 64 MB; rất khó thử thủ công | Unit test ở tầng service, hoặc `curl` với tệp lớn |
| 11 | **Nhật ký phía máy chủ** | Tab "Nhật ký" chỉ ghi hoạt động của trình duyệt, không đọc log sshd/fail2ban | Dùng chip `ssh log`/`fail2ban` ở tab Terminal, hoặc `journalctl` |
| 12 | **Kết nối / lệnh / audit / triển khai khi không có máy chủ** | Mọi thao tác này cần một máy chủ SSH thật | Đây là điều kiện của kịch bản, không phải lỗi |

Ghi chú: ba mục 1, 2, 3 là điểm **lệch giữa API và giao diện** (API có, giao
diện chưa nối); mục 4 và 5 là điều cần nói rõ khi trình bày để người nghe không
hiểu nhầm là tải tệp về máy mình.

### 13.11. Kiểm thử tự động cho GUI

```bash
python -m pytest tests/test_gui.py -q        # 41 passed
python -m pytest tests/test_gui.py -v -k "http or served"
```

Bộ test này không cần trình duyệt: lớp HTTP được gọi bằng yêu cầu HTTP thật
trên loopback. Nó bao phủ: kiểm tra đầu vào của `ConnectionSettings`, dựng
payload API, chặn đường dẫn thoát khỏi web root, kiểu `Content-Type` của
`app.js`/`style.css`, xử lý client ngắt kết nối đột ngột, và render qua HTTP.

Kiểm tra nhanh bằng tay khi không có máy chủ SSH (chạy giao diện ở cổng khác):

```bash
btl gui --port 8799 &
curl -s http://127.0.0.1:8799/api/state
curl -s -X POST http://127.0.0.1:8799/api/render -H 'Content-Type: application/json' -d '{"what":"sshd"}' | head -c 300
curl -s -X POST http://127.0.0.1:8799/api/run -H 'Content-Type: application/json' -d '{"command":"uptime"}'
# {"ok": false, "error": "not connected; open a connection first", ...}
```

### 13.12. Tóm tắt lệnh dùng để kiểm thử GUI

**Khởi động / dừng**

```bash
# chạy trực tiếp (foreground)
btl gui                                  # 127.0.0.1:8765
btl gui --open                           # tự mở trình duyệt
btl gui --host 0.0.0.0 --port 8765        # cho máy khác truy cập (cần ufw)
btl gui --port 8799                      # cổng khác khi 8765 đang bận
btl gui --known-hosts /tmp/kh --downloads-dir /tmp/dl

# chạy nền trên Ubuntu
bash ~/btl-project/scripts/start-gui.sh
cat /tmp/btl-gui.log
kill "$(cat /tmp/btl-gui.pid)"

# mở cổng tường lửa cho giao diện
sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp
sudo ufw status | grep 8765
```

**Kiểm thử tự động**

```bash
python -m pytest tests/test_gui.py -q                     # 41 passed
python -m pytest tests/test_gui.py -v                     # chi tiết từng test
python -m pytest tests/test_gui.py -v -k "http or served" # nhóm HTTP/tĩnh
python -m pytest tests/test_gui.py -v -k "settings or plan"
python -m pytest -q                                        # toàn bộ dự án
```

**Chuẩn bị dữ liệu mẫu trên máy chủ**

```bash
mkdir -p /tmp/guitest && echo "noi dung mau $(date)" > /tmp/guitest/mau.txt
mkdir -p /tmp/guitest/thumuc && cp /tmp/guitest/mau.txt /tmp/guitest/thumuc/
ls ~/.ssh/*.pub
ss -ltnp | grep 8765      # xem giao diện có đang lắng nghe không
```

**Gọi API trực tiếp bằng `curl` (không cần trình duyệt)**

```bash
B=http://127.0.0.1:8765
J='Content-Type: application/json'

# trạng thái phiên (GET)
curl -s $B/api/state

# kết xuất cấu hình (không cần kết nối)
curl -s -X POST $B/api/render -H "$J" -d '{"what":"sshd","port":22}' | head -c 400
curl -s -X POST $B/api/render -H "$J" -d '{"what":"sshd-sftp","sftp_users":"ftpsvc"}'
curl -s -X POST $B/api/render -H "$J" -d '{"what":"fail2ban"}'

# host key (đọc kho tin cậy)
curl -s -X POST $B/api/hostkey_list -H "$J" -d '{}'

# xem trước kế hoạch triển khai (không đổi gì trên máy chủ)
curl -s -X POST $B/api/provision_preview -H "$J" \
  -d '{"group":"sshusers","admin_users":"btladmin","sftp_users":"ftpsvc","fail2ban_ignore":"192.168.118.0/24"}' | head -c 400

# lỗi mong đợi khi chưa kết nối
curl -s -X POST $B/api/run -H "$J" -d '{"command":"uptime"}'
curl -s -X POST $B/api/sftp_list -H "$J" -d '{"path":"/"}'
curl -s -X POST $B/api/audit -H "$J" -d '{"scope":"remote"}'
# {"ok": false, "error": "not connected; open a connection first", ...}

# action không tồn tại
curl -s -X POST $B/api/khong_co -H "$J" -d '{}'
```

**Kết nối và thao tác qua API (khi cần kiểm thử tự động bằng script)**

```bash
B=http://127.0.0.1:8765
J='Content-Type: application/json'

# kết nối
curl -s -X POST $B/api/connect -H "$J" -d '{
  "host":"192.168.118.128","port":22,"username":"tuananh",
  "auth_method":"key","key_path":"/root/.ssh/id_ed25519","passphrase":"1234",
  "sudo_password":"netlab123","known_hosts":"/root/.ssh/known_hosts"}'

# chạy lệnh / thông tin máy chủ
curl -s -X POST $B/api/run -H "$J" -d '{"command":"uname -a"}'
curl -s -X POST $B/api/server_info -H "$J" -d '{}'

# audit
curl -s -X POST $B/api/audit -H "$J" -d '{"scope":"remote"}'
curl -s -X POST $B/api/audit -H "$J" -d '{"scope":"local"}'

# SFTP: liệt kê, tải lên, tải xuống
curl -s -X POST $B/api/sftp_list -H "$J" -d '{"path":"/tmp/guitest","root":""}'
curl -s -X POST $B/api/sftp_list -H "$J" -d '{"path":"/../etc/passwd","root":"/tmp"}'
# phải bị từ chối: parent directory reference
curl -s -X POST $B/api/sftp_upload_inline -H "$J" \
  -d '{"remote_path":"/tmp/guitest/api.txt","content_b64":"aGVsbG8="}'
curl -s -X POST $B/api/sftp_download -H "$J" \
  -d '{"remote_path":"/tmp/guitest/api.txt","local_path":"/tmp/guitest/api-back.txt"}'

# SCP
curl -s -X POST $B/api/scp_upload -H "$J" \
  -d '{"local_path":"/tmp/guitest/mau.txt","remote_path":"/tmp/guitest/scp-api.txt"}'
curl -s -X POST $B/api/scp_download -H "$J" \
  -d '{"remote_path":"/tmp/guitest/scp-api.txt","local_path":"/tmp/guitest/scp-back.txt"}'

# ngắt kết nối
curl -s -X POST $B/api/disconnect -H "$J" -d '{}'
```

**Kiểm tra tĩnh giao diện (không cần trình duyệt)**

```bash
curl -s -I $B/ | head -5                          # 200, text/html
curl -s -I $B/static/app.js | grep -i content-type  # text/javascript
curl -s -I $B/static/style.css | grep -i content-type
curl -s -o /dev/null -w '%{http_code}\n' $B/static/khong-co.js      # 404
# curl tự chuẩn hoá "../" nên phải dùng --path-as-is mới thấy 403
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is $B/static/../../etc/passwd
# 403 (bị chặn thoát khỏi web root); không có --path-as-is thì được 404
```

**Kiểm tra kết quả trên máy chủ sau khi thao tác GUI**

```bash
ls -l /tmp/guitest
diff /tmp/guitest/mau.txt /tmp/guitest/down.txt && echo "khớp từng byte"
sudo grep -c ssh-ed25519 /home/btladmin/.ssh/authorized_keys
sudo fail2ban-client status sshd
sudo ufw status verbose
btl audit --sudo-password netlab123
```

## 14. Kịch bản trình bày 10 phút

1. **1 phút** - Đặt vấn đề: SSH mặc định cho phép mật khẩu, root, forwarding; SCP không có lớp ràng buộc đường dẫn.
2. **2 phút** - Kiến trúc và `btl --help`; nhấn mạnh CLI và GUI dùng chung `service.py`.
3. **1 phút** - `python -m pytest -q` → 286 passed.
4. **2 phút** - Demo: `ssh`, `scp` hai chiều, `sftp` + thử thoát jail.
5. **2 phút** - `btl audit` 18/18, rồi làm yếu cấu hình và audit lại để thấy phát hiện được.
6. **1 phút** - `provision --dry-run` và giải thích thứ tự bước (firewall sau cùng).
7. **1 phút** - Giao diện web: kết nối, duyệt tệp, tab kiểm tra bảo mật.

## 15. Bảng tóm tắt lệnh

| Chức năng | Lệnh |
| --- | --- |
| Unit test | `python -m pytest -q` |
| Render cấu hình | `btl render sshd` (sshd-sftp, fail2ban, firewall, audit) |
| Host key | `btl hostkey list|add|remove <host>` |
| Chạy lệnh từ xa | `btl ssh $A $H "<lệnh>"`, `--info` |
| SCP | `btl scp $A $H <cục bộ> <từ xa>`, `--download`, `-r`, `--preserve-times` |
| SFTP | `btl sftp $A $H --root <dir> --path /`, `--upload`, `--download`, `--resume` |
| Kiểm định | `btl audit $A $H --sudo-password <pwd>`, `--json` |
| Provisioning | `btl provision --host $H ... --dry-run` |
| E2E | `./scripts/test-e2e.sh $H tuananh ~/.ssh/id_ed25519_test` |
| Giao diện | `btl gui --open` / `btl gui --host 0.0.0.0 --port 8765` |

## 16. Xử lý sự cố nhanh

| Hiện tượng | Nguyên nhân | Xử lý |
| --- | --- | --- |
| `private key not found: ~/...` | Bản cũ không mở rộng `~` trong biến | Cập nhật btl, hoặc gõ đường dẫn trực tiếp |
| `Private key file is encrypted` | Khoá có passphrase | Thêm `--passphrase`, hoặc dùng `ssh-agent` |
| E2E đỏ hàng loạt | Khoá có passphrase | Nạp `ssh-agent` hoặc dùng khoá không passphrase |
| `unknown host key for ...` | Chưa tin cậy host key | `btl hostkey add <host>` |
| Mất kết nối sau provision | Firewall hoặc `AllowGroups` | Console VMware: `sudo ufw allow 22/tcp`, `sudo usermod -aG sshusers <user>` |
| `port already in use` | Còn tiến trình GUI cũ | `kill "$(cat /tmp/btl-gui.pid)"` |
| Không mở được GUI từ máy trạm | `ufw` chặn cổng 8765 | `sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp` |
