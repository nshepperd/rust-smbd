#!/usr/bin/env bash
set -euo pipefail

BIN="/home/em/Dev/cro/rust-smbd/target/debug/rust-smbd"
WORKDIR="/tmp/rust-smbd-e2e-$$"
SHARE="$WORKDIR/data"
CLIENT_DIR="$WORKDIR/client"
PORT=14450

cleanup() {
    local rc=$?
    if [[ $rc -ne 0 && -f "$WORKDIR/server.log" ]]; then
        echo "--- server.log ---" >&2
        cat "$WORKDIR/server.log" >&2
    fi
    if [[ -n "${SRV_PID:-}" ]]; then
        kill "$SRV_PID" 2>/dev/null || true
        wait "$SRV_PID" 2>/dev/null || true
    fi
    trash -f "$WORKDIR" 2>/dev/null || true
}
trap cleanup EXIT

mkdir -p "$SHARE/incoming" "$SHARE/incoming_evil" "$CLIENT_DIR"
printf "hello from dantalion data share\n" > "$SHARE/readme.txt"
printf "local upload payload\n" > "$CLIENT_DIR/upload.txt"
ln -s /etc/hostname "$SHARE/evil_symlink"

NT_HASH=$("$BIN" hash-password "testpass")

cat > "$WORKDIR/test.toml" <<EOF
[server]
name = "dantalion"
workgroup = "WORKGROUP"
listen = ["127.0.0.1:$PORT"]
hosts_allow = ["127.0.0.0/8"]
require_encryption = false
max_connections = 16

[[users]]
username = "em"
nt_hash = "$NT_HASH"

[[shares]]
name = "data"
comment = "data"
path = "$SHARE"
read_only = false
guest_mode = "scoped"
guest_read_all = true
guest_read_prefixes = []
guest_write_prefixes = ["incoming"]
EOF

RUST_LOG=info "$BIN" serve "$WORKDIR/test.toml" > "$WORKDIR/server.log" 2>&1 &
SRV_PID=$!
sleep 0.4

echo "=== Test 1: Authenticated SMB 3.1.1 (signed) full CRUD ==="
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -U "em%testpass" \
    --option="client min protocol=SMB3_11" \
    -c "ls; get readme.txt $CLIENT_DIR/got1.txt; put $CLIENT_DIR/upload.txt auth_file.txt; rename auth_file.txt auth_renamed.txt; mkdir auth_dir; rmdir auth_dir; del auth_renamed.txt"
diff -u "$SHARE/readme.txt" "$CLIENT_DIR/got1.txt"
echo "PASS Test 1"

echo "=== Test 2: Authenticated SMB 3.1.1 (AES-128-GCM encrypted) ==="
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -U "em%testpass" --client-protection=encrypt \
    --option="client min protocol=SMB3_11" \
    -c "ls; get readme.txt $CLIENT_DIR/got_enc.txt; put $CLIENT_DIR/upload.txt enc_file.txt; del enc_file.txt"
diff -u "$SHARE/readme.txt" "$CLIENT_DIR/got_enc.txt"
echo "PASS Test 2"

echo "=== Test 3: Scoped Guest read allowed ==="
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -N \
    --option="client min protocol=SMB3_11" \
    -c "ls; get readme.txt $CLIENT_DIR/got_guest.txt"
diff -u "$SHARE/readme.txt" "$CLIENT_DIR/got_guest.txt"
echo "PASS Test 3"

echo "=== Test 4: Scoped Guest write inside incoming/ allowed ==="
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -N \
    --option="client min protocol=SMB3_11" \
    -c "cd incoming; put $CLIENT_DIR/upload.txt g1.txt; rename g1.txt g2.txt; get g2.txt $CLIENT_DIR/got_g2.txt"
diff -u "$CLIENT_DIR/upload.txt" "$CLIENT_DIR/got_g2.txt"
echo "PASS Test 4"

echo "=== Test 5: Scoped Guest write/delete/rename outside incoming/ DENIED ==="
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -N \
    --option="client min protocol=SMB3_11" \
    -c "put $CLIENT_DIR/upload.txt forbidden.txt" >/dev/null 2>&1 || true
if [[ -e "$SHARE/forbidden.txt" ]]; then
    echo "FAIL: guest wrote to share root!" >&2
    exit 1
fi
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -N \
    --option="client min protocol=SMB3_11" \
    -c "cd incoming_evil; put $CLIENT_DIR/upload.txt trap.txt" >/dev/null 2>&1 || true
if [[ -e "$SHARE/incoming_evil/trap.txt" ]]; then
    echo "FAIL: guest bypassed prefix boundary via incoming_evil!" >&2
    exit 1
fi
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -N \
    --option="client min protocol=SMB3_11" \
    -c "rename incoming\\g2.txt escaped.txt" >/dev/null 2>&1 || true
if [[ -e "$SHARE/escaped.txt" ]]; then
    echo "FAIL: guest renamed file out of incoming/!" >&2
    exit 1
fi
smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -N \
    --option="client min protocol=SMB3_11" \
    -c "del readme.txt" >/dev/null 2>&1 || true
if [[ ! -f "$SHARE/readme.txt" ]]; then
    echo "FAIL: guest deleted root file!" >&2
    exit 1
fi
echo "PASS Test 5"

echo "=== Test 6: Symlink escape DENIED ==="
if smbclient //127.0.0.1/data -p "$PORT" -m SMB3_11 -U "em%testpass" \
    --option="client min protocol=SMB3_11" \
    -c "get evil_symlink $CLIENT_DIR/stolen.txt" >/dev/null 2>&1; then
    echo "FAIL: symlink escape succeeded!" >&2
    exit 1
fi
echo "PASS Test 6"

echo "=== Test 7: Legacy SMB 3.00 downgrade DENIED ==="
if smbclient //127.0.0.1/data -p "$PORT" -m SMB3_00 -U "em%testpass" \
    --option="client min protocol=SMB2_02" \
    -c "ls" >/dev/null 2>&1; then
    echo "FAIL: legacy SMB 3.00 dialect was accepted!" >&2
    exit 1
fi
echo "PASS Test 7"

echo "ALL 7 END-TO-END SMBCLIENT TESTS PASSED!"
