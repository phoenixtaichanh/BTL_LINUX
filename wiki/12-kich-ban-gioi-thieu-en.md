# 12 - Project Demonstration Script (English)

> This document is the presentation and testing script for the **BTL - Secure
> network service configuration with SCP, SFTP and SSH** project. Each section
> says which command to run, what to look for, and how to prove the feature
> really works.

## 1. What the project does

The `btl` toolkit (Python) has three tightly coupled parts:

1. **Ubuntu server hardening**: generates an `sshd` drop-in that only allows
   public-key authentication, forbids root login, restricts allowed groups,
   limits authentication attempts; plus fail2ban, ufw, auditd and SFTP jails.
2. **Safe SCP/SFTP**: a pure-Python SCP wire codec with client and server, and
   an SFTP client layer with a virtual root that blocks path traversal and
   symlink escapes.
3. **Interfaces**: the `btl` command line (8 subcommands) and a web GUI, both
   sharing the same service layer.

Architecture:

```
workstation (Windows/Linux)                  Ubuntu server (VMware)
┌───────────────────────────┐                ┌──────────────────────────────┐
│ btl CLI ─┐                │   SSH/SFTP     │ sshd (hardened drop-in)      │
│ btl GUI ─┴─▶ service.py   │ ─────────────▶ │ fail2ban · ufw · auditd      │
│            hostkeys/paths │               │ SFTP jail /opt/sftp-jails/*  │
└───────────────────────────┘                └──────────────────────────────┘
```

## 2. Setting up to open the project

### 2.1. On the Ubuntu server (VMware)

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

### 2.2. On the Windows workstation

```powershell
cd D:\BTL_Linux
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
pip install -e .
btl --version
```

### 2.3. Where to look in the source

| What you want to see | Open |
| --- | --- |
| Command-line entry point | `btl/cli.py` |
| Pure SCP codec | `btl/scp/protocol.py` |
| SCP client/server | `btl/scp/client.py` |
| SFTP client and server | `btl/sftp/client.py`, `btl/sftp/server.py` |
| Host key verification | `btl/ssh/hostkeys.py` |
| SSH connection | `btl/ssh/connection.py` |
| Hardening config rendering | `btl/security/sshd_config.py`, `defense.py` |
| Baseline validation | `btl/security/validate.py` |
| Provisioning | `btl/provision/provisioner.py` |
| Web GUI | `btl/gui/` (`service.py`, `api.py`, `server.py`, `web/`) |
| Tests | `tests/` |

## 3. Set up shell variables

```bash
H=192.168.118.128                  # VM address
A="--user tuananh --identity ~/.ssh/id_ed25519 --passphrase 1234 \
   --known-hosts ~/.ssh/known_hosts"
```

`btl` expands `~` and `$VAR` inside variables itself, so both spellings are
equivalent.

## 4. Feature 1 - Unit tests (no server needed)

```bash
python -m pytest -q                       # 286 passed
python -m pytest tests/test_scp_protocol.py -v
python -m pytest tests/test_paths.py -v
python -m pytest -k "collision" -v         # download overwriting the source file
```

**What it proves:** the SCP codec, path confinement, known_hosts handling,
config rendering, CLI and GUI are correct without any network.

## 5. Feature 2 - Rendering configuration (changes nothing)

```bash
btl render sshd --port 22
btl render sshd-sftp --sftp-users ftpsvc
btl render fail2ban
btl render firewall
btl render audit
```

**What to look for:** `PermitRootLogin no`, `PasswordAuthentication no`,
`AllowGroups sshusers`, `MaxAuthTries 3`, `AllowTcpForwarding no`, the
`Ciphers`/`MACs` lists, and the `Match User ftpsvc` block with
`ChrootDirectory`.

## 6. Feature 3 - Host key management

```bash
btl hostkey list
btl hostkey add $H
btl hostkey list
btl hostkey remove $H
btl hostkey add $H                       # add it back
```

**Man-in-the-middle scenario:** remove the host key and try to connect:

```bash
btl hostkey remove $H
btl ssh $A $H hostname
# error: unknown host key for 192.168.118.128 (ssh-ed25519 SHA256:...).
# Verify the fingerprint out of band, then add it with `btl hostkey add`.
btl hostkey add $H
btl ssh $A $H hostname                    # works again
```

**What it proves:** the project does **not** trust unknown host keys; the
fingerprint must be verified through another channel (the VMware console)
before it is added.

## 7. Feature 4 - Remote SSH

```bash
btl ssh $A $H "hostname; whoami; uptime"
btl ssh $A $H --info
```

`--info` prints the cipher, MAC, KEX and host key type actually negotiated.

## 8. Feature 5 - SCP

The argument order is always `<host> <local> <remote>`; `--download` reverses
the data flow, not the arguments.

```bash
mkdir -p ~/lab && echo "hello $(date)" > ~/lab/a.txt

# upload
btl scp $A $H ~/lab/a.txt /tmp/a-remote.txt
btl ssh $A $H "cat /tmp/a-remote.txt; ls -l /tmp/a-remote.txt"

# download
btl scp $A $H --download ~/lab/a-back.txt $H:/tmp/a-remote.txt
diff ~/lab/a.txt ~/lab/a-back.txt && echo "byte-for-byte identical"

# recursive directory copy
btl scp -r $A $H ./tests /tmp/tests-remote
btl ssh $A $H "find /tmp/tests-remote -type f | wc -l"

# preserve modification times
btl scp $A $H --preserve-times ~/lab/a.txt /tmp/a-times.txt
btl ssh $A $H "stat -c %y /tmp/a-times.txt"
```

**Interoperability with OpenSSH:** files uploaded by `btl` are readable by the
system `scp` and vice versa:

```bash
btl ssh $A $H "scp /tmp/a-remote.txt /tmp/a-from-system.txt"
btl ssh $A $H "md5sum /tmp/a-remote.txt /tmp/a-from-system.txt"
```

**Error handling:** downloading a missing file must report a clear error and
must not leave an empty file behind:

```bash
btl scp $A $H --download ~/lab/missing.txt $H:/tmp/does-not-exist.txt
# error: peer reported a warning: scp: /tmp/does-not-exist.txt: No such file or directory
```

## 9. Feature 6 - SFTP with a virtual root

```bash
# list
btl sftp $A $H --root /tmp --path /

# upload / download (order: host LOCAL REMOTE)
btl sftp $A $H --root /tmp --upload   ~/lab/a.txt /a-sftp.txt
btl sftp $A $H --root /tmp --download ~/lab/a-sftp.txt /a-sftp.txt
diff ~/lab/a.txt ~/lab/a-sftp.txt && echo "byte-for-byte identical"
```

**Prove the defence layer** (all of these must be refused):

```bash
btl sftp $A $H --root /tmp --path /../etc/passwd
btl sftp $A $H --root /tmp --path /../../root
# error: path '/../etc/passwd' contains a parent directory reference
```

**SFTP account jail** (once provisioned):

```bash
btl sftp --user ftpsvc --identity ~/.ssh/id_ed25519_sftp --passphrase 1234 \
         --known-hosts ~/.ssh/known_hosts $H --path /
# shows /upload, and never /etc
```

## 10. Feature 7 - Security audit

```bash
btl audit $A $H --sudo-password netlab123
# Checked 18 directives: 18 compliant, 0 weak, 0 missing.

btl audit $A $H --sudo-password netlab123 --json | head -20
btl audit --sudo-password netlab123        # run locally on the server
```

**Prove the audit really detects problems** (remember to restore):

```bash
btl ssh $A $H "sudo sed -i 's/^MaxAuthTries 3/MaxAuthTries 10/' \
    /etc/ssh/sshd_config.d/00-btl-hardening.conf"
btl audit $A $H --sudo-password netlab123
# ... 1 weak ...   (maxauthtries: expected 3, actual 10)

btl ssh $A $H "sudo sed -i 's/^MaxAuthTries 10/MaxAuthTries 3/' \
    /etc/ssh/sshd_config.d/00-btl-hardening.conf"
btl audit $A $H --sudo-password netlab123     # back to 18/18
```

## 11. Feature 8 - Provisioning

```bash
# 1) preview
btl provision --host $H --user tuananh \
  --identity ~/.ssh/id_ed25519 --passphrase 1234 --sudo-password netlab123 \
  --admin-users btladmin --sftp-users ftpsvc \
  --admin-public-key ~/.ssh/id_ed25519.pub \
  --sftp-public-key ~/.ssh/id_ed25519_sftp.pub \
  --fail2ban-ignore 192.168.118.0/24 --dry-run

# 2) apply for real (drop --dry-run)
btl provision --host $H --user tuananh \
  --identity ~/.ssh/id_ed25519 --passphrase 1234 --sudo-password netlab123 \
  --admin-users btladmin --sftp-users ftpsvc \
  --admin-public-key ~/.ssh/id_ed25519.pub \
  --sftp-public-key ~/.ssh/id_ed25519_sftp.pub \
  --fail2ban-ignore 192.168.118.0/24
```

**Prove idempotency:** run the same command again, then count the keys:

```bash
btl ssh $A $H "sudo grep -c ssh-ed25519 /root/.ssh/authorized_keys || true"
btl ssh $A $H "sudo grep -c ssh-ed25519 /home/btladmin/.ssh/authorized_keys"
btl ssh $A $H "sudo grep -c ssh-ed25519 /home/ftpsvc/.ssh/authorized_keys"
```

The counts must be identical before and after the second run.

**Verify after provisioning:**

```bash
btl audit $A $H --sudo-password netlab123
btl ssh $A $H "sudo sshd -T | grep -E '^(passwordauthentication|permitrootlogin|allowgroups|maxauthtries|allowtcpforwarding)'"
btl ssh $A $H "sudo fail2ban-client status sshd"
btl ssh $A $H "sudo ufw status verbose"
btl ssh $A $H "ls -ld /opt/sftp-jails/ftpsvc /opt/sftp-jails/ftpsvc/upload"
```

> **Keep one VMware console session open** while provisioning: it disables
> password authentication and locks the administrator account password.

## 12. Feature 9 - End-to-end integration test

The suite calls the system `ssh`/`scp`/`sftp`, so the key **must not have a
passphrase** (or must be loaded into `ssh-agent`):

```bash
# option 1: ssh-agent
eval $(ssh-agent -s)
ssh-add ~/.ssh/id_ed25519

# option 2: a dedicated test key
ssh-keygen -q -t ed25519 -N '' -f ~/.ssh/id_ed25519_test -C btl-test
cat ~/.ssh/id_ed25519_test.pub >> ~/.ssh/authorized_keys

cd ~/btl-project
./scripts/test-e2e.sh $H tuananh ~/.ssh/id_ed25519_test
```

Expected result:

```
 passed: 38   failed: 0
```

Eight groups: connection/authentication · access control · hardening ·
SCP (system **and** the project codec) · SFTP · jail · defence in depth ·
cleanup.

## 13. Feature 10 - Web GUI (detailed test script)

### 13.1. Starting it

```bash
# on the Ubuntu server
sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp
source ~/btl-venv/bin/activate
btl gui --host 0.0.0.0 --port 8765
```

Or run it in the background: `bash ~/btl-project/scripts/start-gui.sh`, read
`/tmp/btl-gui.log`, stop with `kill "$(cat /tmp/btl-gui.pid)"`.

On the Windows workstation just run `btl gui --open` (it listens on
`127.0.0.1` only).

Prepare test data first:

```bash
# on the server
mkdir -p /tmp/guitest && echo "sample content $(date)" > /tmp/guitest/sample.txt
ls ~/.ssh/*.pub            # Host Keys needs at least one public key
```

Open `http://192.168.118.128:8765/`. The top bar must read `Chưa kết nối`
(not connected) and the log pane must show `Giao diện đã sẵn sàng`.

### 13.2. Tab 1 - Connection

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Clear the host field and press **Kết nối** | Red toast `the server address must not be empty` |
| 2 | Pick **Khóa công khai**, clear the key path, press connect | Red toast `a private key file is required for key authentication` |
| 3 | Switch to **Mật khẩu** | The key block hides and the password field appears |
| 4 | Switch back to key auth; host `192.168.118.128`, user `tuananh`, key `~/.ssh/id_ed25519`, passphrase `1234`, sudo password `netlab123` | — |
| 5 | Press **Kết nối** | Button shows `Đang kết nối...`, then a green dot and `tuananh@192.168.118.128:22`; green toast |
| 6 | Reconnect with a wrong passphrase | Red toast about the key passphrase, no green dot |
| 7 | Press **Ngắt kết nối** | Back to `Chưa kết nối`, the disconnect button disappears |

**Testing the host key policy separately** (the project's security headline):

```bash
# on the machine running the interface
btl hostkey remove 192.168.118.128
```

Press **Kết nối** again: it must be refused with `unknown host key for
192.168.118.128`. Only ticking **Tự động chấp nhận host key lạ** or re-adding
the host key makes it connect. Untick it afterwards.

### 13.3. Tab 2 - Terminal

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Run `uname -a` | Output in the dark pane, a `[exit 0]` line, green `Thành công` |
| 2 | Click the `whoami` chip | Runs immediately, prints `tuananh` |
| 3 | Run `ls /does-not-exist` | `[stderr]` shows the error, `[exit 2]`, red status |
| 4 | Click the `sshd -T` chip | Needs the sudo password from the Connection tab; without it sudo complains in the output |
| 5 | Press **Thông tin máy chủ** | JSON with cipher, MAC, KEX and host key type |
| 6 | Disconnect, then run `uname -a` again | Red toast `not connected; open a connection first` |

### 13.4. Tab 3 - File manager (SFTP)

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Empty virtual root, path `/tmp/guitest`, press **Liệt kê** | Table lists `sample.txt` with permissions, size, type `tệp` |
| 2 | Click a sub-directory name | The path field changes and the listing reloads |
| 3 | Press **Lên** | Back to the parent directory |
| 4 | Virtual root `/tmp`, path `/`, press list | Still browses, but every path is confined to `/tmp` |
| 5 | With root `/tmp`, enter `/../etc/passwd` and list | Red toast, refused (parent directory reference) - **this is the one to demonstrate** |
| 6 | Destination `/tmp/guitest/up.txt`, choose a small file in `fUpLocal`, press **Tải lên** | Green toast; verify with `ls -l /tmp/guitest/up.txt` on the server |
| 7 | Source `/tmp/guitest/up.txt`, destination `/tmp/guitest/down.txt`, press **Tải xuống** | Green toast; the file lands on the **machine running the interface** (the server); `diff` it there |
| 8 | Disconnect, then press **Liệt kê** | Red toast `not connected; open a connection first` |

### 13.5. Tab 3 - File manager (SCP)

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Upload: local `/tmp/guitest/sample.txt` → remote `/tmp/guitest/scp.txt` | Green toast, the file appears on the server |
| 2 | Download: remote `/tmp/guitest/scp.txt` → local `/tmp/guitest/scp-back.txt` | Green toast, `diff` matches |
| 3 | Tick **Đệ quy** and upload a small directory | The whole tree is copied |
| 4 | Tick **Giữ thời gian sửa** and compare `stat -c %y` on both sides | Timestamps preserved |
| 5 | Download a path that does not exist | Red toast with the real server error, no empty file created |

### 13.6. Tab 4 - Security check

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Press **Máy chủ từ xa** | Three summary pills (compliant/weak/missing), the 18-directive table, green status when all pass |
| 2 | On the server set `MaxAuthTries 10` in `/etc/ssh/sshd_config.d/00-btl-hardening.conf`, then re-run | The `maxauthtries` row turns red **Yếu**, the "Yếu" pill reads 1 |
| 3 | Restore `3` and re-run | Everything compliant again |
| 4 | Press **Máy cục bộ** while the GUI runs on Windows | Red toast (`sshd -T` does not exist) - a known limitation, see 13.10 |

### 13.7. Tab 5 - Host Keys

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Press **Danh sách** | Table with host, key type and SHA256 fingerprint |
| 2 | Host `192.168.118.128`, key file `~/.ssh/id_ed25519.pub`, press **Thêm** (after removing it first) | Green toast with the fingerprint; the table reloads |
| 3 | Press **Xóa** for that host | Toast `Đã xóa n host key` |
| 4 | Press **Xóa** again | Toast reports 0 keys removed |

Note: the `.pub` path is read on the **machine running the interface**, not on
the SSH server.

### 13.8. Tab 6 - Configuration

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Pick `sshd_config (hardening)` and press **Kết xuất** | `PermitRootLogin no`, `PasswordAuthentication no`, `MaxAuthTries 3`... |
| 2 | Pick the SFTP Match block, enter `ftpsvc`, render | A `Match User ftpsvc` block with `ChrootDirectory` |
| 3 | Set the port to `2222` and render `sshd` | `Port 2222` appears in the output |
| 4 | Render `fail2ban`, `ufw script`, `auditd rules` in turn | Each produces its own content |
| 5 | Press **Sao chép** | Green toast on `localhost`/HTTPS; see 13.10 when opened via IP over HTTP |

### 13.9. Tab 7 - Deployment and Tab 8 - Log

| Step | Action | Expected |
| --- | --- | --- |
| 1 | Group `sshusers`, admin `btladmin`, SFTP `ftpsvc`, the `.pub` keys, ignore `192.168.118.0/24` | — |
| 2 | Press **Xem trước kế hoạch** | `<details>` blocks for every config file plus `admin script`, `sftp script`, `install script`, `apply script`; toast `Đã dựng kế hoạch, chưa thay đổi gì` |
| 3 | On the server: `ls /etc/ssh/sshd_config.d/` and `id btladmin` | **Nothing changed** - this is the point to prove |
| 4 | Enter a non-existent `.pub` path and preview | Red toast `could not read the public key ...` |
| 5 | Press **Áp dụng lên máy chủ**, then cancel the confirm dialog | Nothing happens |
| 6 | (Optional, risky) Apply and confirm | The step list is ordered and the firewall step is **last**; afterwards the security check must be fully compliant |
| 7 | Tab **Nhật ký**: press **Xóa nhật ký** | The log pane is empty |

### 13.10. GUI features that CANNOT be tested

These are the things you **cannot** prove through the browser interface,
with the reason and the alternative way to check them.

| # | Feature | Why the GUI cannot test it | Alternative |
| --- | --- | --- | --- |
| 1 | **Resume on upload** | The `Tiếp tục (resume)` checkbox exists in the HTML but `app.js` never reads it; the file goes through `sftp_upload_inline`, which has no `resume` parameter | `btl sftp --upload --resume`, or call the `sftp_upload` API from a script (unit tested) |
| 2 | **File content preview** | The `sftp_read` API exists but **no button** in the interface calls it | `POST /api/sftp_read` with `curl`, or read the file over SFTP from the CLI |
| 3 | **Upload by local path on the GUI host** | The `sftp_upload` API takes `local_path`, but the interface always uses `sftp_upload_inline` with bytes from the browser | Call the API with `curl`/a script (unit tested) |
| 4 | **Download to the user's machine** | The download buttons write the file on the **machine running the interface** (`local_path` is a server-side path); nothing is pushed to the browser. The `--downloads-dir` flag is declared but **never used** | Check the file on the server, or use `btl sftp --download` from the workstation |
| 5 | **Resume from the file list** | The download form carries `resume`, but the per-row "Tải về" button does not pass it | Use the download form (with the checkbox) instead of the table button |
| 6 | **Host keys on a non-22 port** | The Host Keys form has no port field, so the API default 22 is always used | `btl hostkey add host --port 2222` |
| 7 | **Local security check on Windows** | There is no `sshd` on Windows, so `sshd -T` fails; it only works on Linux with sshd | Run the GUI on the Ubuntu server and press **Máy cục bộ** |
| 8 | **Clipboard copy over plain HTTP** | `navigator.clipboard` only exists in a secure context (HTTPS or localhost); at `http://192.168.118.128:8765` the copy button fails | Open `http://127.0.0.1:8765` on the server itself, or use HTTPS |
| 9 | **GUI login / authorisation** | The interface has **no** login or HTTPS, so there is nothing to test; protection relies on binding `127.0.0.1` and ufw | Verify with `ufw status` and the `--host` flag |
| 10 | **Large uploads** | `MAX_INLINE_BYTES` is 32 MB and `MAX_BODY_BYTES` is 64 MB; hard to exercise by hand | Service-layer unit tests, or `curl` with a large file |
| 11 | **Server-side logs** | The "Nhật ký" tab only records browser activity; it does not read sshd/fail2ban logs | Use the `ssh log`/`fail2ban` chips in the Terminal tab, or `journalctl` |
| 12 | **Connect / run / audit / deploy without a server** | All of these need a real SSH server | This is a precondition of the script, not a defect |

Note: items 1-3 are **API/UI gaps** (the API supports it, the interface does not
wire it up); items 4-5 are worth stating explicitly during the presentation so
nobody assumes downloads reach their own laptop.

### 13.11. Automated GUI tests

```bash
python -m pytest tests/test_gui.py -q        # 41 passed
python -m pytest tests/test_gui.py -v -k "http or served"
```

No browser is needed: the HTTP layer is exercised with real HTTP requests on
loopback. Coverage includes `ConnectionSettings` validation, API payload
building, blocking paths that escape the web root, the `Content-Type` of
`app.js`/`style.css`, handling a client that hangs up, and rendering over HTTP.

Quick manual checks without an SSH server (run the GUI on another port):

```bash
btl gui --port 8799 &
curl -s http://127.0.0.1:8799/api/state
curl -s -X POST http://127.0.0.1:8799/api/render -H 'Content-Type: application/json' -d '{"what":"sshd"}' | head -c 300
curl -s -X POST http://127.0.0.1:8799/api/run -H 'Content-Type: application/json' -d '{"command":"uptime"}'
# {"ok": false, "error": "not connected; open a connection first", ...}
```

### 13.12. Command summary for testing the GUI

**Start / stop**

```bash
# run in the foreground
btl gui                                  # 127.0.0.1:8765
btl gui --open                           # open the browser automatically
btl gui --host 0.0.0.0 --port 8765        # reachable from other machines (needs ufw)
btl gui --port 8799                      # another port when 8765 is busy
btl gui --known-hosts /tmp/kh --downloads-dir /tmp/dl

# run in the background on Ubuntu
bash ~/btl-project/scripts/start-gui.sh
cat /tmp/btl-gui.log
kill "$(cat /tmp/btl-gui.pid)"

# open the firewall for the interface
sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp
sudo ufw status | grep 8765
```

**Automated tests**

```bash
python -m pytest tests/test_gui.py -q                     # 41 passed
python -m pytest tests/test_gui.py -v                     # one line per test
python -m pytest tests/test_gui.py -v -k "http or served" # HTTP/static group
python -m pytest tests/test_gui.py -v -k "settings or plan"
python -m pytest -q                                        # whole project
```

**Prepare sample data on the server**

```bash
mkdir -p /tmp/guitest && echo "sample content $(date)" > /tmp/guitest/sample.txt
mkdir -p /tmp/guitest/subdir && cp /tmp/guitest/sample.txt /tmp/guitest/subdir/
ls ~/.ssh/*.pub
ss -ltnp | grep 8765      # is the interface listening?
```

**Call the API directly with `curl` (no browser)**

```bash
B=http://127.0.0.1:8765
J='Content-Type: application/json'

# session state (GET)
curl -s $B/api/state

# render configuration (no connection needed)
curl -s -X POST $B/api/render -H "$J" -d '{"what":"sshd","port":22}' | head -c 400
curl -s -X POST $B/api/render -H "$J" -d '{"what":"sshd-sftp","sftp_users":"ftpsvc"}'
curl -s -X POST $B/api/render -H "$J" -d '{"what":"fail2ban"}'

# host keys (read the trusted store)
curl -s -X POST $B/api/hostkey_list -H "$J" -d '{}'

# preview the provisioning plan (changes nothing on the server)
curl -s -X POST $B/api/provision_preview -H "$J" \
  -d '{"group":"sshusers","admin_users":"btladmin","sftp_users":"ftpsvc","fail2ban_ignore":"192.168.118.0/24"}' | head -c 400

# expected errors without a connection
curl -s -X POST $B/api/run -H "$J" -d '{"command":"uptime"}'
curl -s -X POST $B/api/sftp_list -H "$J" -d '{"path":"/"}'
curl -s -X POST $B/api/audit -H "$J" -d '{"scope":"remote"}'
# {"ok": false, "error": "not connected; open a connection first", ...}

# unknown action
curl -s -X POST $B/api/no_such_action -H "$J" -d '{}'
```

**Connect and operate through the API (for scripted testing)**

```bash
B=http://127.0.0.1:8765
J='Content-Type: application/json'

# connect
curl -s -X POST $B/api/connect -H "$J" -d '{
  "host":"192.168.118.128","port":22,"username":"tuananh",
  "auth_method":"key","key_path":"/root/.ssh/id_ed25519","passphrase":"1234",
  "sudo_password":"netlab123","known_hosts":"/root/.ssh/known_hosts"}'

# run a command / server info
curl -s -X POST $B/api/run -H "$J" -d '{"command":"uname -a"}'
curl -s -X POST $B/api/server_info -H "$J" -d '{}'

# audit
curl -s -X POST $B/api/audit -H "$J" -d '{"scope":"remote"}'
curl -s -X POST $B/api/audit -H "$J" -d '{"scope":"local"}'

# SFTP: list, upload, download
curl -s -X POST $B/api/sftp_list -H "$J" -d '{"path":"/tmp/guitest","root":""}'
curl -s -X POST $B/api/sftp_list -H "$J" -d '{"path":"/../etc/passwd","root":"/tmp"}'
# must be refused: parent directory reference
curl -s -X POST $B/api/sftp_upload_inline -H "$J" \
  -d '{"remote_path":"/tmp/guitest/api.txt","content_b64":"aGVsbG8="}'
curl -s -X POST $B/api/sftp_download -H "$J" \
  -d '{"remote_path":"/tmp/guitest/api.txt","local_path":"/tmp/guitest/api-back.txt"}'

# SCP
curl -s -X POST $B/api/scp_upload -H "$J" \
  -d '{"local_path":"/tmp/guitest/sample.txt","remote_path":"/tmp/guitest/scp-api.txt"}'
curl -s -X POST $B/api/scp_download -H "$J" \
  -d '{"remote_path":"/tmp/guitest/scp-api.txt","local_path":"/tmp/guitest/scp-back.txt"}'

# disconnect
curl -s -X POST $B/api/disconnect -H "$J" -d '{}'
```

**Static checks of the interface (no browser)**

```bash
curl -s -I $B/ | head -5                          # 200, text/html
curl -s -I $B/static/app.js | grep -i content-type  # text/javascript
curl -s -I $B/static/style.css | grep -i content-type
curl -s -o /dev/null -w '%{http_code}\n' $B/static/missing.js      # 404
# curl normalises "../", so --path-as-is is required to see the 403
curl -s -o /dev/null -w '%{http_code}\n' --path-as-is $B/static/../../etc/passwd
# 403 (escape blocked); without --path-as-is you get 404
```

**Verify results on the server after a GUI action**

```bash
ls -l /tmp/guitest
diff /tmp/guitest/sample.txt /tmp/guitest/down.txt && echo "byte-for-byte identical"
sudo grep -c ssh-ed25519 /home/btladmin/.ssh/authorized_keys
sudo fail2ban-client status sshd
sudo ufw status verbose
btl audit --sudo-password netlab123
```

## 14. Ten-minute presentation script

1. **1 min** - The problem: default SSH allows passwords, root and forwarding; SCP has no path confinement layer.
2. **2 min** - Architecture and `btl --help`; stress that the CLI and the GUI share `service.py`.
3. **1 min** - `python -m pytest -q` → 286 passed.
4. **2 min** - Demo: `ssh`, `scp` both directions, `sftp` and an attempted jail escape.
5. **2 min** - `btl audit` 18/18, then weaken the config and audit again to show detection.
6. **1 min** - `provision --dry-run`, and explain the step ordering (firewall last).
7. **1 min** - Web GUI: connect, browse files, security check tab.

## 15. Command cheat sheet

| Feature | Command |
| --- | --- |
| Unit tests | `python -m pytest -q` |
| Render config | `btl render sshd` (sshd-sftp, fail2ban, firewall, audit) |
| Host keys | `btl hostkey list|add|remove <host>` |
| Remote command | `btl ssh $A $H "<command>"`, `--info` |
| SCP | `btl scp $A $H <local> <remote>`, `--download`, `-r`, `--preserve-times` |
| SFTP | `btl sftp $A $H --root <dir> --path /`, `--upload`, `--download`, `--resume` |
| Audit | `btl audit $A $H --sudo-password <pwd>`, `--json` |
| Provisioning | `btl provision --host $H ... --dry-run` |
| E2E | `./scripts/test-e2e.sh $H tuananh ~/.ssh/id_ed25519_test` |
| GUI | `btl gui --open` / `btl gui --host 0.0.0.0 --port 8765` |

## 16. Quick troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `private key not found: ~/...` | Older build did not expand `~` inside variables | Update btl, or type the path directly |
| `Private key file is encrypted` | Key has a passphrase | Add `--passphrase`, or use `ssh-agent` |
| E2E fails everywhere | Key has a passphrase | Load `ssh-agent` or use a passphrase-less key |
| `unknown host key for ...` | Host key not trusted yet | `btl hostkey add <host>` |
| Connection lost after provisioning | Firewall or `AllowGroups` | VMware console: `sudo ufw allow 22/tcp`, `sudo usermod -aG sshusers <user>` |
| `port already in use` | An old GUI process is running | `kill "$(cat /tmp/btl-gui.pid)"` |
| GUI unreachable from the workstation | `ufw` blocks port 8765 | `sudo ufw allow from 192.168.118.0/24 to any port 8765 proto tcp` |
