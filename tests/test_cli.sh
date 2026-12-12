#!/bin/bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
ENROLL="$ROOT_DIR/scripts/howdy-tpm-enroll"
CLI="$ROOT_DIR/scripts/howdy-tpm"
STATUS="$ROOT_DIR/tools/status.sh"

bash -n "$ENROLL" "$CLI" "$STATUS"

TMPDIR=$(mktemp -d /tmp/howdy-tpm-cli-test-XXXXXX)
trap 'rm -rf "$TMPDIR"' EXIT

expect_fail() {
	local rc=0
	"$@" >/dev/null 2>"$TMPDIR/err.log" || rc=$?
	if [[ $rc -eq 0 ]]; then
		echo "FAIL: expected non-zero exit for: $*" >&2
		exit 1
	fi
}

SELF_USER=$(id -un)
SELF_UID=$(id -u)
NOBODY_UID=$(id -u nobody)

# 1. --help works unprivileged
"$ENROLL" --help >/dev/null
"$CLI" >/dev/null
"$STATUS" --help >/dev/null

# 2. Mutually exclusive -u/--user and -U/--uid rejected in all tools
expect_fail "$ENROLL" -u "$SELF_USER" -U "$SELF_UID"
expect_fail "$ENROLL" -U "$SELF_UID" -u "$SELF_USER"
expect_fail "$CLI" doctor -u "$SELF_USER" -U "$SELF_UID"
expect_fail "$CLI" status -U "$SELF_UID" -u "$SELF_USER"
expect_fail "$CLI" test -u "$SELF_USER" -U "$SELF_UID"
expect_fail "$STATUS" -u "$SELF_USER" -U "$SELF_UID"

# 3. Invalid prefixes rejected
expect_fail "$ENROLL" --cred-prefix relative/path/ -u "$SELF_USER"
expect_fail "$ENROLL" --cred-prefix /etc/howdy-tpm/../users/ -u "$SELF_USER"
expect_fail "$ENROLL" --name-prefix "" -u "$SELF_USER"
expect_fail "$ENROLL" --name-prefix "bad/name" -u "$SELF_USER"
expect_fail "$CLI" status --cred-prefix relative/path/
expect_fail "$STATUS" --name-prefix "bad name"

# 4. --list and --remove-all cannot be combined with -u or -U (must fail with exit 2 and clear message)
expect_usage_err() {
	local rc=0
	"$@" >/dev/null 2>"$TMPDIR/err.log" || rc=$?
	if [[ $rc -ne 2 ]]; then
		echo "FAIL: expected exit 2 for: $* (got $rc)" >&2
		exit 1
	fi
}

expect_usage_err "$ENROLL" --list -u "$SELF_USER"
expect_usage_err "$ENROLL" --list -U "$SELF_UID"
expect_usage_err "$ENROLL" --remove-all -u "$SELF_USER"
expect_usage_err "$ENROLL" --remove-all -U "$SELF_UID"

# 5. Strict separation: -u rejects numeric UID (unless literally a username), -U rejects username
if [[ -z $(getent passwd -- "$SELF_UID" | awk -F: -v u="$SELF_UID" '$1==u {print $1}') ]]; then
	expect_fail "$STATUS" -u "$SELF_UID"
fi
expect_fail "$STATUS" -U "$SELF_USER"

# 6. Oversized username (> LOGIN_NAME_MAX - 1) rejected
LOGIN_MAX=$(getconf LOGIN_NAME_MAX 2>/dev/null || echo 256)
TOO_LONG=$(python3 -c "print('a' * $LOGIN_MAX)")
expect_fail "$STATUS" -u "$TOO_LONG"

# 7. Mock systemd-creds in PATH to verify tools/status.sh multi-user output & secret non-leakage
mkdir -p "$TMPDIR/bin" "$TMPDIR/creds"
cat >"$TMPDIR/bin/systemd-creds" <<'EOF'
#!/bin/bash
set -eu
mode=$1; shift
name=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --name=*) name=${1#--name=}; shift ;;
    --name) name=$2; shift 2 ;;
    --) shift; break ;;
    *) break ;;
  esac
done
cred=$1
expected=$(sed -n '1p' "$cred")
[[ "$name" == "$expected" ]] || exit 1
tail -n +2 "$cred"
EOF
chmod +x "$TMPDIR/bin/systemd-creds"

printf 'custom-%s\nsuper-secret-1\n' "$SELF_UID" > "$TMPDIR/creds/p-${SELF_UID}.cred"
printf 'custom-%s\nsuper-secret-2\n' "$NOBODY_UID" > "$TMPDIR/creds/p-${NOBODY_UID}.cred"
chmod 600 "$TMPDIR/creds/p-${SELF_UID}.cred" "$TMPDIR/creds/p-${NOBODY_UID}.cred"

OUT=$(PATH="$TMPDIR/bin:$PATH" "$STATUS" --cred-prefix "$TMPDIR/creds/p-" --name-prefix "custom-")
echo "$OUT" | grep -q "uid       $SELF_UID ($SELF_USER)"
echo "$OUT" | grep -q "uid       $NOBODY_UID (nobody)"
echo "$OUT" | grep -q "unseals   yes"
if echo "$OUT" | grep -q "super-secret"; then
	echo "FAIL: secret leaked in status.sh output!" >&2
	exit 1
fi

OUT_USER=$(PATH="$TMPDIR/bin:$PATH" "$STATUS" -u "$SELF_USER" --cred-prefix "$TMPDIR/creds/p-" --name-prefix "custom-")
echo "$OUT_USER" | grep -q "uid       $SELF_UID ($SELF_USER)"

OUT_UID=$(PATH="$TMPDIR/bin:$PATH" "$STATUS" -U "$NOBODY_UID" --cred-prefix "$TMPDIR/creds/p-" --name-prefix "custom-")
echo "$OUT_UID" | grep -q "uid       $NOBODY_UID (nobody)"

# Wrong name-prefix must fail unseal
expect_fail env PATH="$TMPDIR/bin:$PATH" "$STATUS" -U "$SELF_UID" --cred-prefix "$TMPDIR/creds/p-" --name-prefix "wrong-"

echo "test_cli: ALL PASSED"
