#!/bin/bash
# BTL demo - run every feature once against the local VM.
cd ~/btl-project || exit 2
BTL=~/btl-venv/bin/btl
A="--user tuananh --identity ~/.ssh/id_ed25519 --passphrase 1234 --known-hosts ~/.ssh/known_hosts"
H=192.168.118.128
W=/tmp/btl-demo
rm -rf $W; mkdir -p $W/src; echo "hello from the workstation" > $W/src/a.txt
echo "nested" > $W/src/nested/b.txt 2>/dev/null || { mkdir -p $W/src/nested; echo "nested" > $W/src/nested/b.txt; }

step() { printf "\n\033[1m== %s ==\033[0m\n" "$1"; }

step "1. render (no network)"
$BTL render sshd --port 22 | head -6

step "2. hostkey"
$BTL hostkey list

step "3. ssh"
$BTL ssh $A $H "hostname; id -un; uptime | cut -d, -f1"

step "4. scp upload / download"
$BTL scp $A $H $W/src/a.txt $W/a-remote.txt
$BTL scp $A $H --download $W/a-back.txt $H:$W/a-remote.txt
diff $W/src/a.txt $W/a-back.txt && echo "round trip OK"

step "5. sftp (positional order: host LOCAL REMOTE, for both directions)"
$BTL sftp $A $H --root /tmp --upload $W/src/a.txt /btl-demo-sftp.txt
$BTL sftp $A $H --root /tmp --download $W/sftp-back.txt /btl-demo-sftp.txt
diff $W/src/a.txt $W/sftp-back.txt && echo "round trip OK"
$BTL sftp $A $H --root /tmp --path /upload

step "6. sftp path escape is refused"
$BTL sftp $A $H --root /tmp --path /../etc/passwd 2>&1 | tail -1

step "7. audit"
$BTL audit $A $H --sudo-password netlab123

step "8. provision --dry-run (first lines)"
$BTL provision --host $H --user tuananh --identity ~/.ssh/id_ed25519 \
    --passphrase 1234 --sudo-password netlab123 --admin-users btladmin \
    --sftp-users ftpsvc --admin-public-key ~/.ssh/id_ed25519.pub \
    --sftp-public-key ~/.ssh/id_ed25519_sftp.pub \
    --fail2ban-ignore 192.168.118.0/24 --dry-run | head -5

echo
echo "done"
