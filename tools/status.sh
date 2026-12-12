#!/bin/bash
# Report whether user credentials unseal -- WITHOUT printing secrets.
#
#   sudo tools/status.sh [-u USER | -U UID] [--cred-prefix P] [--name-prefix P]
#
# Written after the author echoed a real account password to a terminal by
# running `systemd-creds decrypt ... -` directly. There is never a reason to
# print the secret; only whether it unseals and how long it is.
set -uo pipefail

CRED_PREFIX="/etc/howdy-tpm/users/"
NAME_PREFIX="howdy-tpm-"
OPT_USER=""
OPT_UID=""
HAS_USER=0
HAS_UID=0

die_usage() { echo "$*" >&2; exit 2; }
need_arg() { [[ $2 -ge 2 ]] || die_usage "option $1 requires an argument"; }

validate_prefixes() {
	[[ -n $CRED_PREFIX && ${CRED_PREFIX:0:1} == / ]] \
		|| die_usage "invalid --cred-prefix (must be a non-empty absolute path)"
	[[ "/$CRED_PREFIX/" != *"/../"* ]] \
		|| die_usage "invalid --cred-prefix (must not contain '..' segment)"
	[[ -n $NAME_PREFIX ]] \
		|| die_usage "invalid --name-prefix (must be non-empty)"
	[[ $NAME_PREFIX != */* && ! $NAME_PREFIX =~ [[:space:][:cntrl:]] ]] \
		|| die_usage "invalid --name-prefix (contains disallowed characters)"
}

login_name_max_chars() {
	local m
	m=$(getconf LOGIN_NAME_MAX 2>/dev/null || echo 256)
	[[ $m =~ ^[0-9]+$ && $m -gt 1 ]] || m=256
	printf '%s' "$((m - 1))"
}

while [[ $# -gt 0 ]]; do
	case $1 in
		-u|--user)
			need_arg "$1" $#
			[[ $HAS_UID -eq 0 ]] || die_usage "cannot use both -u/--user and -U/--uid"
			OPT_USER=$2; HAS_USER=1; shift 2 ;;
		-U|--uid)
			need_arg "$1" $#
			[[ $HAS_USER -eq 0 ]] || die_usage "cannot use both -u/--user and -U/--uid"
			OPT_UID=$2; HAS_UID=1; shift 2 ;;
		--cred-prefix)
			need_arg "$1" $#
			CRED_PREFIX=$2; shift 2 ;;
		--name-prefix)
			need_arg "$1" $#
			NAME_PREFIX=$2; shift 2 ;;
		-h|--help)
			sed -n '2,8p' "$0" | sed 's/^# \?//'
			exit 0 ;;
		*) die_usage "unknown option: $1" ;;
	esac
done

validate_prefixes

check_uid_file() {
	local uid=$1 cred=$2
	local cname="${NAME_PREFIX}${uid}"
	local p_entry uname len
	p_entry=$(getent passwd "$uid" 2>/dev/null || true)
	uname=${p_entry%%:*}
	[[ -n $uname ]] || uname="<deleted>"

	printf '  uid       %s (%s)\n' "$uid" "$uname"
	printf '  file      %s (%s, %s bytes)\n' "$cred" \
		"$(stat -c '%U:%G %a' "$cred")" "$(stat -c %s "$cred")"
	printf '  name      %s\n' "$cname"

	# Length only. Piped to wc; the value never reaches a terminal or a log.
	if len=$(systemd-creds decrypt --name="$cname" -- "$cred" - 2>/dev/null | wc -c); then
		if [[ ${len:-0} -gt 0 ]]; then
			printf '  unseals   yes (%s bytes)\n' "$len"
			return 0
		fi
	fi
	echo "  unseals   NO -- TPM state changed, or wrong --name-prefix"
	return 1
}

if [[ $HAS_USER -eq 1 ]]; then
	max_len=$(login_name_max_chars)
	[[ -n $OPT_USER && ${#OPT_USER} -le $max_len ]] \
		|| die_usage "invalid username length (max $max_len chars)"
	[[ $OPT_USER != */* && ! $OPT_USER =~ [[:cntrl:]] ]] \
		|| die_usage "invalid username: $OPT_USER"
	entry=$(getent passwd -- "$OPT_USER" 2>/dev/null || true)
	[[ -n $entry ]] || { echo "  unknown user: $OPT_USER"; exit 1; }
	resolved_name=${entry%%:*}
	[[ $resolved_name == "$OPT_USER" ]] \
		|| die_usage "-u/--user requires a username (use -U/--uid for numeric UID)"
	uid=$(printf '%s' "$entry" | cut -d: -f3)
	cred="${CRED_PREFIX}${uid}.cred"
	[[ -f $cred ]] || { echo "  no credential for $OPT_USER (uid $uid) at $cred"; exit 1; }
	check_uid_file "$uid" "$cred"
	exit $?
elif [[ $HAS_UID -eq 1 ]]; then
	[[ $OPT_UID =~ ^[0-9]+$ ]] \
		|| die_usage "-U/--uid requires a non-negative integer UID"
	cred="${CRED_PREFIX}${OPT_UID}.cred"
	[[ -f $cred ]] || { echo "  no credential for uid $OPT_UID at $cred"; exit 1; }
	check_uid_file "$OPT_UID" "$cred"
	exit $?
fi

shopt -s nullglob
entries=()
for f in "${CRED_PREFIX}"*.cred; do
	rest=${f#"$CRED_PREFIX"}
	uid_part=${rest%.cred}
	[[ $uid_part =~ ^[0-9]+$ ]] || continue
	entries+=("$uid_part:$f")
done
shopt -u nullglob

if [[ ${#entries[@]} -eq 0 ]]; then
	echo "  no credentials matching ${CRED_PREFIX}<uid>.cred"
	exit 1
fi

rc=0
while IFS=: read -r uid_part f; do
	check_uid_file "$uid_part" "$f" || rc=1
done < <(printf '%s\n' "${entries[@]}" | sort -t: -k1,1n)
exit "$rc"
