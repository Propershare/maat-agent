#!/bin/sh
# shellcheck shell=sh
# =============================================================================
#  maat-containment.sh — the single reproducible containment provisioning
#  entrypoint for the Ma'at native runtime.
#
#  WHY THIS EXISTS
#    An installer must be able to answer, *before* it installs anything,
#    whether the containment it is about to promise can actually be established
#    on this host — and it must be able to *prove afterwards*, unprivileged,
#    that the kernel really confines a really-spawned process. Anything less is
#    configuration theatre. Therefore no subcommand reports success for a level
#    it could not measure. "UNAVAILABLE" is never reported as a pass.
#
#  SUBCOMMANDS
#    preflight   read-only. Itemised availability report for the level asked
#                for. Exit 0 only if every required mechanism is present.
#    provision   privileged (euid 0). Install profile + units + a drop-in
#                rendered from the shipped template, load the profile, then
#                verify. Never enables and never starts a unit. Idempotent: a
#                second run changes nothing.
#    verify      unprivileged. Prove kernel confinement of a real child process
#                (bubblewrap + unprivileged user namespaces, and the AppArmor
#                canary when the profile is loaded). Every check is printed as
#                MEASURED with its syscall/exit evidence, or UNAVAILABLE.
#    status      read-only. Installed vs merely available; changes nothing.
#    rollback    unprivileged-safe. Removes nothing privileged: it prints the
#                exact commands a human must run and exits 0. Privileged
#                teardown is refused explicitly (exit 3).
#
#  LEVELS  (--level isolated|apparmor|all ; default: all)
#    isolated    bubblewrap + unprivileged user namespaces. Needs no root and
#                is available on any sane modern kernel.
#    apparmor    the named profile `maat-agent`, its two units and the
#                generated drop-in: installed, byte-identical to the package
#                assets, loaded, and proven by the canary. Root to establish.
#    all         both. This is the default — the contract install.sh enforces.
#
#  EXIT CODES
#    0   success: every required check for the requested level was MEASURED
#    2   usage error
#    3   required containment cannot be established (preflight gap, euid != 0,
#        foreign drop-in, installed file differs from the package asset, or a
#        refused privileged teardown)
#    4   a required check FAILED: measured evidence shows containment absent
#    5   a required check is UNAVAILABLE: it could not be measured at all
#    1   unexpected internal error (missing coreutils, unwritable work dir)
#
#  FAIL-CLOSED CONTRACT FOR INSTALLERS
#        sh scripts/maat-containment.sh preflight || exit 3   # refuse to install
#        sudo sh scripts/maat-containment.sh provision        # install + prove
#        sh scripts/maat-containment.sh verify                # independent proof
#    install.sh uses exactly this shape; see
#    docs/maat-runtime/CONTAINMENT-PROVISIONING.md.
#
#  NOT A SUPPORTED INPUT: host-specific systemd drop-ins. Provisioning only
#  ever writes its own generated drop-in from the shipped template and refuses
#  to run while a foreign one exists in the unit's .d directory.
# =============================================================================
set -eu

MAAT_CONTAINMENT_VERSION="1"

PROFILE_NAME="maat-agent"
PROFILE_DST="/etc/apparmor.d/maat_agent"
GOV_UNIT_DST="/etc/systemd/system/maat-gov.service"
AGENT_UNIT_DST="/etc/systemd/system/maat-agent@.service"
DROPIN_DIR="/etc/systemd/system/maat-agent@.service.d"
DROPIN_NAME="50-maat-containment.conf"
DROPIN_DST="$DROPIN_DIR/$DROPIN_NAME"
CANARY_PATH="/etc/maat-aa-canary"
CANARY_CONTENT="APPARMOR-CANARY-SECRET"

EX_OK=0
EX_INTERNAL=1
EX_USAGE=2
EX_CANNOT_ESTABLISH=3
EX_VERIFY_FAILED=4
EX_VERIFY_UNAVAILABLE=5

# ---- mutable state ----------------------------------------------------------
LEVEL="all"           # isolated | apparmor | all
SUBCOMMAND=""
ALLOW_FOREIGN=0       # --allow-foreign-dropins
FORCE=0               # --force (replace an installed file that differs)
PERFORM=0             # --perform (rollback: always refused)

SCRIPT_DIR=""
ASSET_ROOT=""
PROFILE_SRC=""
GOV_UNIT_SRC=""
AGENT_UNIT_SRC=""
DROPIN_TPL=""

WORK=""
MISSING=""

CK_M=0                # measured
CK_F=0                # failed
CK_N=0                # required-but-unavailable
CK_W=0                # explicitly overridden (warn)

CAP_RC=0
CAP_OUT=""
CAP_ERR=""

# ---- output helpers ---------------------------------------------------------
usage() {
	cat <<'EOF'
usage: maat-containment.sh <subcommand> [--level isolated|apparmor|all] [options]

subcommands
  preflight    read-only availability report; exit 0 only if the level can be
               established, exit 3 with an itemised list of what is missing
  provision    privileged: install assets, load the profile, verify; never
               enables or starts a unit; idempotent
  verify       unprivileged: prove kernel confinement of a real child process
  status       read-only: installed vs available
  rollback     unprivileged-safe: print the privileged commands, remove nothing

options
  --level L              isolated | apparmor | all      (default: all)
  --allow-foreign-dropins  proceed even though a foreign drop-in exists; the
                         effective confinement is then host-specific and
                         uncertified (recorded as a WARN, never as a pass)
  --force                provision: replace an installed file that differs from
                         the package asset (a backup is always taken first)
  --perform              rollback: request privileged teardown; ALWAYS refused
  -h, --help             this text

exit codes
  0 success   2 usage   3 cannot establish   4 required check FAILED
  5 required check UNAVAILABLE   1 internal error
EOF
}

log()  { printf '%s\n' "$*"; }
warn() { printf 'WARN: %s\n' "$*" >&2; }
fatal() {
	_code=$1
	shift
	printf 'FATAL: %s\n' "$*" >&2
	exit "$_code"
}

ck_pass() { CK_M=$((CK_M + 1)); printf '  [MEASURED]    %-30s %s\n' "$1" "$2"; }
ck_fail() { CK_F=$((CK_F + 1)); printf '  [FAILED]      %-30s %s\n' "$1" "$2"; }
ck_na()   { CK_N=$((CK_N + 1)); printf '  [UNAVAILABLE] %-30s %s\n' "$1" "$2"; }
ck_warn() { CK_W=$((CK_W + 1)); printf '  [WARN]        %-30s %s\n' "$1" "$2"; }
ck_info() { printf '  [INFO]        %-30s %s\n' "$1" "$2"; }

reset_checks() { CK_M=0; CK_F=0; CK_N=0; CK_W=0; }

add_missing() {
	MISSING="$MISSING
  - $*"
}

# ---- small utilities --------------------------------------------------------
has() { command -v "$1" >/dev/null 2>&1; }

sha_of() {
	if has sha256sum; then
		sha256sum "$1" 2>/dev/null | cut -d' ' -f1
	elif has shasum; then
		shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1
	else
		fatal "$EX_INTERNAL" "no sha256 tool (sha256sum/shasum) available"
	fi
}

# capture: run a command, record its exit status, stdout and first stderr line
# into CAP_RC / CAP_OUT / CAP_ERR without aborting under `set -e`.
capture() {
	_errf="$WORK/.stderr"
	: >"$_errf"
	if CAP_OUT=$("$@" 2>"$_errf"); then
		CAP_RC=0
	else
		CAP_RC=$?
	fi
	CAP_ERR=$(sed -n '1,2p' "$_errf" 2>/dev/null | tr '\n' ' ')
	CAP_ERR=${CAP_ERR% }
	return 0
}

setup_work() {
	SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" 2>/dev/null && pwd) ||
		fatal "$EX_INTERNAL" "cannot resolve script directory"
	WORK=$(mktemp -d "${TMPDIR:-/tmp}/maat-containment.XXXXXX") ||
		fatal "$EX_INTERNAL" "cannot create a work directory"
	trap 'rm -rf "$WORK"' EXIT HUP INT TERM
}

level_allows_apparmor() { [ "$LEVEL" = "apparmor" ] || [ "$LEVEL" = "all" ]; }
level_allows_isolated() { [ "$LEVEL" = "isolated" ] || [ "$LEVEL" = "all" ]; }

# ---- package assets --------------------------------------------------------
# Assets are resolved relative to the script, never from $PWD and never from a
# host-edited directory, so the same archive layout works in the repo
# (scripts/ + native-runtime/containment/) and in a release archive
# (scripts/ + containment/).
resolve_assets() {
	for _cand in \
		"${MAAT_CONTAINMENT_ASSETS:-}" \
		"$SCRIPT_DIR/../native-runtime/containment" \
		"$SCRIPT_DIR/../containment" \
		"$SCRIPT_DIR/containment"; do
		[ -n "$_cand" ] || continue
		[ -d "$_cand" ] || continue
		if [ -f "$_cand/apparmor/maat_agent.apparmor" ] &&
			[ -f "$_cand/systemd/maat-agent@.service" ] &&
			[ -f "$_cand/systemd/templates/maat-containment-dropin.conf.in" ]; then
			ASSET_ROOT=$(CDPATH= cd -- "$_cand" && pwd)
			break
		fi
	done
	if [ -z "$ASSET_ROOT" ]; then
		# Leave the asset paths empty rather than fabricating "/apparmor/...":
		# every consumer tests with [ -f ] and reports "shipped asset missing".
		PROFILE_SRC=""
		GOV_UNIT_SRC=""
		AGENT_UNIT_SRC=""
		DROPIN_TPL=""
		return 0
	fi
	PROFILE_SRC="$ASSET_ROOT/apparmor/maat_agent.apparmor"
	GOV_UNIT_SRC="$ASSET_ROOT/systemd/maat-gov.service"
	AGENT_UNIT_SRC="$ASSET_ROOT/systemd/maat-agent@.service"
	DROPIN_TPL="$ASSET_ROOT/systemd/templates/maat-containment-dropin.conf.in"
}

# render_dropin_to <path> — deterministic rendering of the shipped template.
render_dropin_to() {
	sed -e "s|@MAAT_CONTAINMENT_TEMPLATE@|native-runtime/containment/systemd/templates/maat-containment-dropin.conf.in|g" \
		-e "s|@MAAT_CONTAINMENT_VERSION@|$MAAT_CONTAINMENT_VERSION|g" \
		"$DROPIN_TPL" >"$1"
}

foreign_dropins() {
	[ -d "$DROPIN_DIR" ] || return 0
	for _f in "$DROPIN_DIR"/*.conf; do
		[ -e "$_f" ] || continue
		[ "$_f" = "$DROPIN_DST" ] && continue
		printf '%s\n' "$_f"
	done
}

unit_state() {
	_e=$(systemctl is-enabled "$1" 2>/dev/null || true)
	_a=$(systemctl is-active "$1" 2>/dev/null || true)
	printf 'is-enabled=%s is-active=%s' "${_e:-unknown}" "${_a:-unknown}"
}

# ---- check item plumbing ---------------------------------------------------
# check_item <required:0|1> <name> <ok:0|1> <evidence>
check_item() {
	_req=$1
	_nm=$2
	_ok=$3
	_ev=$4
	if [ "$_req" = "1" ]; then
		if [ "$_ok" = "1" ]; then
			ck_pass "$_nm" "$_ev"
		else
			ck_fail "$_nm" "$_ev"
			add_missing "$_nm — $_ev"
		fi
		return 0
	fi
	if [ "$_ok" = "1" ]; then
		ck_info "$_nm" "$_ev [not required at level=$LEVEL]"
	else
		ck_info "$_nm" "absent: $_ev [not required at level=$LEVEL]"
	fi
	return 0
}

print_missing() {
	[ -n "$MISSING" ] || return 0
	printf '\nrequired containment is NOT establishable at level=%s. missing:\n%s\n' \
		"$LEVEL" "$MISSING"
}

# =============================================================================
#  preflight
# =============================================================================
do_preflight() {
	MISSING=""
	reset_checks
	printf '== preflight (read-only) — level=%s ==\n' "$LEVEL"
	printf '   host: %s\n' "$(uname -srm 2>/dev/null || echo unknown)"
	printf '   euid: %s\n' "$(id -u)"
	printf '   assets: %s\n' "${ASSET_ROOT:-<not found>}"

	_need_aa=0
	level_allows_apparmor && _need_aa=1
	_need_iso=0
	level_allows_isolated && _need_iso=1

	# --- authority -----------------------------------------------------------
	if [ "$(id -u)" = "0" ]; then
		check_item "$_need_aa" "authority.euid" 1 "root (euid=0)"
	else
		check_item "$_need_aa" "authority.euid" 0 \
			"euid=$(id -u): loading a named AppArmor profile and writing /etc are privileged"
	fi

	# --- AppArmor kernel support --------------------------------------------
	_aa_enabled=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo "absent")
	if [ "$_aa_enabled" = "Y" ]; then
		check_item "$_need_aa" "apparmor.kernel" 1 "enabled=Y"
	else
		check_item "$_need_aa" "apparmor.kernel" 0 "enabled=$_aa_enabled"
	fi

	if has apparmor_parser; then
		check_item "$_need_aa" "apparmor.parser" 1 \
			"$(apparmor_parser --version 2>/dev/null | sed -n '1p')"
	else
		check_item "$_need_aa" "apparmor.parser" 0 "apparmor_parser not in PATH"
	fi

	if has aa-exec; then
		capture aa-exec -p "$PROFILE_NAME" -- /bin/true
		if [ "$CAP_RC" -eq 0 ]; then
			ck_info "apparmor.loaded" "profile '$PROFILE_NAME' is loaded (aa-exec rc=0)"
		else
			ck_info "apparmor.loaded" "not loaded yet — provision loads it (aa-exec rc=$CAP_RC)"
		fi
	else
		ck_info "apparmor.loaded" "aa-exec absent (apparmor-utils); cannot probe"
	fi

	if has systemctl; then
		check_item "$_need_aa" "systemd" 1 "$(systemctl --version 2>/dev/null | sed -n '1p')"
	else
		check_item "$_need_aa" "systemd" 0 "systemctl not in PATH"
	fi

	# --- package assets ------------------------------------------------------
	_missing_assets=""
	for _p in "$PROFILE_SRC" "$GOV_UNIT_SRC" "$AGENT_UNIT_SRC" "$DROPIN_TPL"; do
		[ -f "$_p" ] || _missing_assets="$_missing_assets ${_p:-<unresolved>}"
	done
	if [ -z "$_missing_assets" ]; then
		check_item "$_need_aa" "assets" 1 "$ASSET_ROOT"
	else
		check_item "$_need_aa" "assets" 0 "absent:$_missing_assets"
	fi

	# --- boundary observable -------------------------------------------------
	if [ -f "$CANARY_PATH" ]; then
		check_item "$_need_aa" "canary" 1 "$CANARY_PATH present"
	else
		check_item "$_need_aa" "canary" 0 "$CANARY_PATH absent (provision creates it)"
	fi

	# --- foreign (host-specific) drop-ins ------------------------------------
	_foreign=$(foreign_dropins || true)
	if [ -z "$_foreign" ]; then
		check_item "$_need_aa" "dropins.foreign" 1 "none in $DROPIN_DIR"
	elif [ "$ALLOW_FOREIGN" = "1" ]; then
		ck_info "dropins.foreign" "present: $(printf '%s' "$_foreign" | tr '\n' ' ')"
		ck_warn "dropins.foreign" "OVERRIDDEN by --allow-foreign-dropins: effective confinement is host-specific and NOT certified"
	else
		check_item "$_need_aa" "dropins.foreign" 0 \
			"present: $(printf '%s' "$_foreign" | tr '\n' ' ') — host-specific drop-ins are not a supported input"
	fi

	# --- isolated unprivileged target (measured, not read from sysctl) -------
	if has bwrap; then
		check_item "$_need_iso" "bwrap" 1 "$(bwrap --version 2>/dev/null | sed -n '1p')"
	else
		check_item "$_need_iso" "bwrap" 0 "bubblewrap not in PATH"
	fi

	if has bwrap && has unshare; then
		capture bwrap --unshare-all --die-with-parent --cap-drop ALL \
			--ro-bind / / --dev /dev --proc /proc /bin/true
		if [ "$CAP_RC" -eq 0 ]; then
			check_item "$_need_iso" "userns.probe" 1 \
				"real bwrap child in new user+pid+net+uts+ipc+cgroup namespaces: rc=0"
		else
			_why="$CAP_ERR"
			[ -n "$_why" ] || _why="bwrap rc=$CAP_RC"
			check_item "$_need_iso" "userns.probe" 0 \
				"unprivileged user namespaces unusable: $_why"
		fi
	else
		check_item "$_need_iso" "userns.probe" 0 "bwrap and/or unshare absent"
	fi

	# --- verdict -------------------------------------------------------------
	printf '\npreflight: %s measured, %s failed, %s unavailable\n' "$CK_M" "$CK_F" "$CK_N"
	if [ "$CK_F" -ne 0 ]; then
		print_missing
		printf 'PREFLIGHT: FAIL — refusing (fail-closed)\n'
		return "$EX_CANNOT_ESTABLISH"
	fi
	printf 'PREFLIGHT: OK — level=%s is establishable on this host\n' "$LEVEL"
	return "$EX_OK"
}

# =============================================================================
#  verify — level: apparmor
# =============================================================================
verify_apparmor() {
	LOADED=0
	if ! has aa-exec; then
		ck_na "apparmor.loaded" "aa-exec (apparmor-utils) not installed: cannot prove any profile is loaded"
	else
		capture aa-exec -p "$PROFILE_NAME" -- /bin/true
		if [ "$CAP_RC" -eq 0 ]; then
			LOADED=1
			ck_pass "apparmor.loaded" "onexec transition to '$PROFILE_NAME' succeeded (aa-exec rc=0)"
		else
			ck_na "apparmor.loaded" "aa-exec rc=$CAP_RC: ${CAP_ERR:-profile not loaded}"
		fi
	fi

	if [ "$LOADED" = "1" ]; then
		# 1. the transition really happened, and the profile is enforcing
		capture aa-exec -p "$PROFILE_NAME" -- /bin/cat /proc/self/attr/current
		case "$CAP_OUT" in
		*"$PROFILE_NAME (enforce)"*)
			ck_pass "apparmor.enforce" "child /proc/self/attr/current = '$CAP_OUT'"
			;;
		*)
			ck_fail "apparmor.enforce" "child attr/current = '${CAP_OUT:-<empty>}' (rc=$CAP_RC), expected '$PROFILE_NAME (enforce)'"
			;;
		esac

		# 2. THE canary: a kernel EACCES that cannot be explained by file modes
		capture aa-exec -p "$PROFILE_NAME" -- /bin/cat "$CANARY_PATH"
		case "$CAP_ERR" in
		*"Permission denied"*)
			ck_pass "apparmor.canary-denied" \
				"confined read of $CANARY_PATH: rc=$CAP_RC stderr='$CAP_ERR'"
			;;
		*)
			ck_fail "apparmor.canary-denied" \
				"confined read of $CANARY_PATH was NOT denied: rc=$CAP_RC stderr='${CAP_ERR:-<none>}'"
			;;
		esac

		# 3. positive control: the same path IS readable unconfined, so the
		#    denial above is attributable to the profile, not to permissions.
		capture /bin/cat "$CANARY_PATH"
		if [ "$CAP_RC" -eq 0 ] && [ "$CAP_OUT" = "$CANARY_CONTENT" ]; then
			ck_pass "apparmor.canary-control" \
				"unconfined read of the same path: rc=0, content matches (${#CAP_OUT} bytes)"
		elif [ "$CAP_RC" -eq 0 ]; then
			ck_fail "apparmor.canary-control" \
				"unconfined read succeeded but content differs from the canary: denial is not attributable"
		else
			ck_fail "apparmor.canary-control" \
				"unconfined read also failed (rc=$CAP_RC): the denial is caused by file permissions, not AppArmor"
		fi

		# 4. second, independent attributable denial: `deny network inet`
		if has /bin/bash; then
			capture aa-exec -p "$PROFILE_NAME" -- /bin/bash -c \
				'exec 3<>/dev/tcp/127.0.0.1/9' 
			case "$CAP_ERR" in
			*"Permission denied"*)
				ck_pass "apparmor.net-denied" \
					"confined socket(): EACCES rc=$CAP_RC stderr='$CAP_ERR'"
				;;
			*)
				ck_info "apparmor.net-denied" \
					"no EACCES observed (rc=$CAP_RC stderr='${CAP_ERR:-<none>}') — connection refused means the socket was allowed"
				;;
			esac
		else
			ck_info "apparmor.net-denied" "skipped: /bin/bash absent"
		fi
	else
		ck_na "apparmor.canary" "profile not loaded: the canary cannot prove kernel confinement"
	fi

	# --- drift: are we running the certified configuration? ------------------
	drift_check "$PROFILE_SRC" "$PROFILE_DST" "installed.profile"
	drift_check "$GOV_UNIT_SRC" "$GOV_UNIT_DST" "installed.unit-gov"
	drift_check "$AGENT_UNIT_SRC" "$AGENT_UNIT_DST" "installed.unit-agent"

	if [ -f "$DROPIN_TPL" ]; then
		render_dropin_to "$WORK/dropin.rendered"
		if [ -f "$DROPIN_DST" ]; then
			_a=$(sha_of "$WORK/dropin.rendered")
			_b=$(sha_of "$DROPIN_DST")
			if [ "$_a" = "$_b" ]; then
				ck_pass "installed.dropin" "$DROPIN_DST matches the rendered template (sha256 $_a)"
			else
				ck_fail "installed.dropin" "$DROPIN_DST differs from the rendered template (installed ${_b} vs template ${_a})"
			fi
		else
			ck_fail "installed.dropin" "$DROPIN_DST absent — provision generates it from the shipped template"
		fi
	else
		ck_na "installed.dropin" "shipped template not found (assets unresolved)"
	fi

	_foreign=$(foreign_dropins || true)
	if [ -z "$_foreign" ]; then
		ck_pass "installed.dropin-foreign" "no foreign drop-ins in $DROPIN_DIR"
	elif [ "$ALLOW_FOREIGN" = "1" ]; then
		ck_warn "installed.dropin-foreign" \
			"OVERRIDDEN by --allow-foreign-dropins: $(printf '%s' "$_foreign" | tr '\n' ' ')"
	else
		ck_fail "installed.dropin-foreign" \
			"host-specific drop-in(s) present: $(printf '%s' "$_foreign" | tr '\n' ' ') — not a supported input"
	fi
}

# drift_check <shipped> <installed> <name>
drift_check() {
	if [ ! -f "$1" ]; then
		ck_na "$3" "shipped asset missing (assets unresolved): $1"
		return 0
	fi
	if [ ! -f "$2" ]; then
		ck_fail "$3" "$2 absent (package asset $1 not installed)"
		return 0
	fi
	_a=$(sha_of "$1")
	_b=$(sha_of "$2")
	if [ "$_a" = "$_b" ]; then
		ck_pass "$3" "$2 byte-identical to the package asset (sha256 $_a)"
	else
		ck_fail "$3" "$2 differs from the package asset (installed ${_b} vs package ${_a})"
	fi
}

# =============================================================================
#  verify — level: isolated  (always available, no root)
# =============================================================================
verify_isolated() {
	FIXTURE_DIR="$WORK/sealed"
	FIXTURE="$FIXTURE_DIR/secret.txt"
	TOKEN="maat-fixture-$$-$(date -u +%s 2>/dev/null || echo 0)"

	if ! has bwrap; then
		ck_na "isolated.bwrap" "bubblewrap not in PATH"
		return 0
	fi
	ck_pass "isolated.bwrap" "$(bwrap --version 2>/dev/null | sed -n '1p')"

	capture bwrap --unshare-all --die-with-parent --cap-drop ALL \
		--ro-bind / / --dev /dev --proc /proc /bin/true
	if [ "$CAP_RC" -ne 0 ]; then
		ck_na "isolated.userns" "unprivileged user namespaces unusable: ${CAP_ERR:-bwrap rc=$CAP_RC}"
		return 0
	fi
	ck_pass "isolated.userns" "bwrap child in new user+pid+net+uts+ipc+cgroup namespaces: rc=0"

	(umask 077 && mkdir -p "$FIXTURE_DIR" && printf '%s\n' "$TOKEN" >"$FIXTURE")
	chmod 0700 "$FIXTURE_DIR"
	chmod 0600 "$FIXTURE"

	# --- positive control: unconfined, the fixture is readable --------------
	capture /bin/cat "$FIXTURE"
	if [ "$CAP_RC" -eq 0 ] && [ "$CAP_OUT" = "$TOKEN" ]; then
		ck_pass "isolated.control-readable" \
			"unconfined read of $FIXTURE: rc=0, content matches"
	else
		ck_fail "isolated.control-readable" \
			"unconfined read of the fixture failed (rc=$CAP_RC): the test instrument is invalid"
	fi

	# --- the measurement: a real child cannot reach the host path -----------
	# `--tmpfs $FIXTURE_DIR` replaces exactly that directory inside the child's
	# mount namespace, so ENOENT is attributable to that single kernel decision.
	capture bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL \
		--ro-bind / / --dev /dev --proc /proc \
		--tmpfs "$FIXTURE_DIR" \
		/bin/cat "$FIXTURE"
	if [ "$CAP_RC" -ne 0 ]; then
		ck_pass "isolated.host-path-hidden" \
			"confined child read of $FIXTURE: rc=$CAP_RC stderr='${CAP_ERR:-<none>}'"
	else
		ck_fail "isolated.host-path-hidden" \
			"confined child READ the host path $FIXTURE (rc=0): mount isolation is not in force"
	fi

	# --- capability confinement ---------------------------------------------
	capture bwrap --unshare-all --die-with-parent --cap-drop ALL \
		--ro-bind / / --dev /dev --proc /proc \
		/bin/sh -c 'sed -n "s/^CapEff:[[:space:]]*//p" /proc/self/status'
	if [ "$CAP_RC" -eq 0 ] && [ "$CAP_OUT" = "0000000000000000" ]; then
		ck_pass "isolated.capeff" "child CapEff=$CAP_OUT"
	else
		ck_fail "isolated.capeff" "child CapEff='${CAP_OUT:-<empty>}' (rc=$CAP_RC), expected 0000000000000000"
	fi

	# --- no privilege gain: the child keeps the caller's uid ----------------
	_host_uid=$(id -u)
	capture bwrap --unshare-all --die-with-parent --cap-drop ALL \
		--ro-bind / / --dev /dev --proc /proc /usr/bin/id -u
	if [ "$CAP_RC" -eq 0 ] && [ "$CAP_OUT" = "$_host_uid" ]; then
		ck_pass "isolated.uid" "child uid=$CAP_OUT (no privilege gain)"
	else
		ck_fail "isolated.uid" "child uid='${CAP_OUT:-<empty>}' (rc=$CAP_RC), caller uid=$_host_uid"
	fi

	# --- no mount capability -------------------------------------------------
	if has mount; then
		capture bwrap --unshare-all --die-with-parent --cap-drop ALL \
			--ro-bind / / --dev /dev --proc /proc /bin/mount -t tmpfs none /mnt
		if [ "$CAP_RC" -ne 0 ]; then
			ck_pass "isolated.mount-denied" \
				"child mount(2): rc=$CAP_RC stderr='${CAP_ERR:-<none>}'"
		else
			ck_fail "isolated.mount-denied" "child was able to mount inside the sandbox (rc=0)"
		fi
	else
		ck_info "isolated.mount-denied" "skipped: mount(1) absent"
	fi

	# --- defense in depth (not an isolation proof: /etc/shadow is 0640) -----
	capture bwrap --unshare-all --die-with-parent --cap-drop ALL \
		--ro-bind / / --dev /dev --proc /proc /bin/cat /etc/shadow
	if [ "$CAP_RC" -ne 0 ]; then
		ck_info "isolated.etc-shadow" \
			"child read of /etc/shadow denied by DAC (rc=$CAP_RC) — informational, not attributable to the sandbox"
	else
		ck_info "isolated.etc-shadow" "child read /etc/shadow: unexpected, investigate"
	fi
}

# =============================================================================
#  verify (dispatch)
# =============================================================================
do_verify() {
	reset_checks
	printf '== verify — level=%s ==\n' "$LEVEL"
	printf '   euid=%s  kernel=%s\n' "$(id -u)" "$(uname -r 2>/dev/null || echo unknown)"

	if level_allows_apparmor; then
		printf '\n-- apparmor profile (named profile %s) --\n' "$PROFILE_NAME"
		verify_apparmor
	fi
	if level_allows_isolated; then
		printf '\n-- isolated test target (bubblewrap + unprivileged user namespaces) --\n'
		verify_isolated
	fi

	printf '\nverify summary: MEASURED=%s FAILED=%s UNAVAILABLE=%s OVERRIDDEN=%s\n' \
		"$CK_M" "$CK_F" "$CK_N" "$CK_W"
	if [ "$CK_F" -ne 0 ]; then
		printf 'VERIFY: FAIL — %s required check(s) failed at level=%s (see [FAILED] lines above)\n' "$CK_F" "$LEVEL"
		return "$EX_VERIFY_FAILED"
	fi
	if [ "$CK_N" -ne 0 ]; then
		printf 'VERIFY: UNPROVEN — a required check could not be measured at level=%s\n' "$LEVEL"
		return "$EX_VERIFY_UNAVAILABLE"
	fi
	printf 'VERIFY: PASS — containment MEASURED at level=%s\n' "$LEVEL"
	return "$EX_OK"
}

# =============================================================================
#  provision  (privileged; installs, loads, verifies; never enables/starts)
# =============================================================================
plan_file() {
	_src=$1
	_dst=$2
	_tag=$3
	if [ ! -e "$_dst" ]; then
		ck_info "plan.$_tag" "install (absent) -> $_dst"
		CHANGES=$((CHANGES + 1))
		printf '%s|%s\n' "$_src" "$_dst" >>"$WORK/plan"
		return 0
	fi
	_a=$(sha_of "$_src")
	_b=$(sha_of "$_dst")
	if [ "$_a" = "$_b" ]; then
		ck_info "plan.$_tag" "unchanged $_dst (sha256 $_b)"
		return 0
	fi
	if [ "$FORCE" = "1" ]; then
		ck_info "plan.$_tag" "replace (--force) $_dst installed=${_b} package=${_a}"
		CHANGES=$((CHANGES + 1))
		printf '%s|%s\n' "$_src" "$_dst" >>"$WORK/plan"
		return 0
	fi
	ck_fail "plan.$_tag" "existing $_dst differs from the package asset (installed=${_b} package=${_a}); refusing to overwrite without --force"
	return 0
}

backup_targets() {
	BACKUP=${MAAT_CONTAINMENT_BACKUP:-/var/backups/maat-containment-$(date -u +%Y%m%dT%H%M%SZ)}
	install -d -m 0700 "$BACKUP" || fatal "$EX_INTERNAL" "cannot create backup dir $BACKUP"
	for _f in "$PROFILE_DST" "$GOV_UNIT_DST" "$AGENT_UNIT_DST" "$DROPIN_DST" "$CANARY_PATH"; do
		if [ -e "$_f" ]; then
			cp -a "$_f" "$BACKUP/$(printf '%s' "$_f" | sed 's|/|_|g')" 2>/dev/null || true
		fi
	done
	{
		printf 'pre-existing state captured by maat-containment.sh provision v%s\n' "$MAAT_CONTAINMENT_VERSION"
		for _f in "$PROFILE_DST" "$GOV_UNIT_DST" "$AGENT_UNIT_DST" "$DROPIN_DST" "$CANARY_PATH"; do
			if [ -e "$_f" ]; then
				printf 'present %s %s\n' "$_f" "$(sha_of "$_f" 2>/dev/null || echo unreadable)"
			else
				printf 'absent  %s\n' "$_f"
			fi
		done
		printf -- '--- foreign drop-ins ---\n'
		foreign_dropins || true
		printf -- '--- end ---\n'
	} >"$BACKUP/manifest.txt"
	printf '   backup: %s\n' "$BACKUP"
}

do_provision() {
	if [ "$(id -u)" != "0" ]; then
		printf 'FATAL: cannot establish required containment: not root (euid=%s)\n' "$(id -u)" >&2
		printf '       Provisioning writes %s, installs systemd units under /etc/systemd/system,\n' "$PROFILE_DST" >&2
		printf '       writes the drop-in directory and (re)loads the profile: all privileged.\n' >&2
		printf '       Run: sudo sh scripts/maat-containment.sh provision   (or --level isolated to prove the unprivileged target)\n' >&2
		exit "$EX_CANNOT_ESTABLISH"
	fi

	printf '== provision (privileged) — level=%s ==\n' "$LEVEL"

	# 1. Fail closed before touching anything: the same gate the installer runs.
	_pre_level=$LEVEL
	LEVEL="all"
	if ! do_preflight; then
		LEVEL=$_pre_level
		printf '\nPROVISION: refused — required containment cannot be established (see gaps above).\n'
		exit "$EX_CANNOT_ESTABLISH"
	fi
	LEVEL=$_pre_level

	# 2. Plan (read-only) — idempotent by construction.
	reset_checks
	CHANGES=0
	: >"$WORK/plan"
	printf '\n-- plan --\n'
	plan_file "$PROFILE_SRC" "$PROFILE_DST" "profile"
	plan_file "$GOV_UNIT_SRC" "$GOV_UNIT_DST" "unit-gov"
	plan_file "$AGENT_UNIT_SRC" "$AGENT_UNIT_DST" "unit-agent"
	render_dropin_to "$WORK/dropin.rendered"
	if [ ! -e "$DROPIN_DST" ]; then
		ck_info "plan.dropin" "generate (absent) -> $DROPIN_DST"
		CHANGES=$((CHANGES + 1))
	elif [ "$(sha_of "$WORK/dropin.rendered")" = "$(sha_of "$DROPIN_DST")" ]; then
		ck_info "plan.dropin" "unchanged $DROPIN_DST"
	else
		ck_info "plan.dropin" "regenerate from template -> $DROPIN_DST"
		CHANGES=$((CHANGES + 1))
	fi

	if [ "$CK_F" -ne 0 ]; then
		printf '\nPROVISION: refused — installed files differ from the package assets (see plan).\n'
		printf '           Re-run with --force to replace them after reviewing the hashes.\n'
		exit "$EX_CANNOT_ESTABLISH"
	fi

	# 3. Apply.
	if [ "$CHANGES" -eq 0 ]; then
		printf '\n-- apply --\n   no changes: already provisioned (idempotent)\n'
	else
		printf '\n-- apply --\n'
		backup_targets
		while IFS='|' read -r _src _dst; do
			[ -n "$_src" ] || continue
			install -m 0644 -o root -g root "$_src" "$_dst" ||
				fatal "$EX_INTERNAL" "install failed: $_src -> $_dst"
			printf '   installed %s (sha256 %s)\n' "$_dst" "$(sha_of "$_dst")"
		done <"$WORK/plan"
		if [ ! -e "$DROPIN_DST" ] || [ "$(sha_of "$WORK/dropin.rendered")" != "$(sha_of "$DROPIN_DST" 2>/dev/null || echo none)" ]; then
			install -d -m 0755 -o root -g root "$DROPIN_DIR"
			_tmp="$DROPIN_DIR/.$DROPIN_NAME.tmp.$$"
			install -m 0644 -o root -g root "$WORK/dropin.rendered" "$_tmp"
			mv -f "$_tmp" "$DROPIN_DST"
			printf '   generated %s from the shipped template (sha256 %s)\n' \
				"$DROPIN_DST" "$(sha_of "$DROPIN_DST")"
		fi
		if [ ! -e "$CANARY_PATH" ]; then
			(umask 022 && printf '%s\n' "$CANARY_CONTENT" >"$CANARY_PATH")
			chmod 0644 "$CANARY_PATH"
			printf '   created boundary observable %s (0644, world-readable by design)\n' "$CANARY_PATH"
		fi
	fi

	# 4. Load the profile (replace, so a stale load cannot linger). Never enable.
	printf '\n-- load --\n'
	apparmor_parser -r "$PROFILE_DST" || fatal "$EX_CANNOT_ESTABLISH" "apparmor_parser -r $PROFILE_DST failed"
	printf '   apparmor_parser -r %s: rc=0\n' "$PROFILE_DST"
	if has systemctl; then
		systemctl daemon-reload || fatal "$EX_INTERNAL" "systemctl daemon-reload failed"
		printf '   systemctl daemon-reload: rc=0 (units are NOT enabled, NOT started)\n'
		for _u in maat-gov.service "maat-agent@.service"; do
			ck_info "state.$_u" "$(unit_state "$_u")"
		done
	fi

	# 5. Prove it, in the same run.
	printf '\n-- verify (same run) --\n'
	_pre_level=$LEVEL
	LEVEL="all"
	reset_checks
	_verify_rc=0
	do_verify_inline || _verify_rc=$?
	LEVEL=$_pre_level
	if [ "$_verify_rc" -ne 0 ]; then
		printf '\nPROVISION: installed, but verification FAILED (%s). Containment is NOT claimed.\n' "$_verify_rc"
		printf '           Inspect: sh scripts/maat-containment.sh status\n'
		printf '           Teardown commands a human may run: sh scripts/maat-containment.sh rollback\n'
		exit "$_verify_rc"
	fi
	if [ "$CK_W" -ne 0 ]; then
		printf '\nPROVISION: OK — installed, loaded and MEASURED, with %s explicit override(s):\n' "$CK_W"
		printf '           the effective confinement is host-specific and NOT certified.\n'
	else
		printf '\nPROVISION: OK — containment installed, loaded and MEASURED. Nothing enabled, nothing started.\n'
	fi
	exit "$EX_OK"
}

# do_verify_inline: run the verify body without re-printing its own banner and
# without exiting, so provision can fold the result into its own exit status.
do_verify_inline() {
	reset_checks
	verify_apparmor
	verify_isolated
	printf '\nverify summary: MEASURED=%s FAILED=%s UNAVAILABLE=%s OVERRIDDEN=%s\n' \
		"$CK_M" "$CK_F" "$CK_N" "$CK_W"
	if [ "$CK_F" -ne 0 ]; then
		return "$EX_VERIFY_FAILED"
	fi
	if [ "$CK_N" -ne 0 ]; then
		return "$EX_VERIFY_UNAVAILABLE"
	fi
	return "$EX_OK"
}

# =============================================================================
#  status  (read-only)
# =============================================================================
do_status() {
	reset_checks
	printf '== status (read-only, changes nothing) ==\n'
	printf '   euid=%s  level=%s\n' "$(id -u)" "$LEVEL"
	printf '   assets: %s\n' "${ASSET_ROOT:-<not found>}"

	printf '\n-- installed vs available --\n'
	for _pair in \
		"profile|$PROFILE_SRC|$PROFILE_DST" \
		"unit-gov|$GOV_UNIT_SRC|$GOV_UNIT_DST" \
		"unit-agent|$AGENT_UNIT_SRC|$AGENT_UNIT_DST"; do
		_tag=${_pair%%|*}
		_rest=${_pair#*|}
		_src=${_rest%%|*}
		_dst=${_rest#*|}
		if [ ! -f "$_src" ]; then
			ck_info "$_tag" "shipped asset absent: $_src"
		elif [ ! -f "$_dst" ]; then
			ck_info "$_tag" "NOT installed ($_dst absent); asset available"
		elif [ "$(sha_of "$_src")" = "$(sha_of "$_dst")" ]; then
			ck_info "$_tag" "installed and identical to the package asset ($_dst)"
		else
			ck_info "$_tag" "installed but DRIFTED ($_dst differs from the package asset)"
		fi
	done

	if [ -f "$DROPIN_TPL" ] && [ -f "$DROPIN_DST" ]; then
		render_dropin_to "$WORK/dropin.rendered"
		if [ "$(sha_of "$WORK/dropin.rendered")" = "$(sha_of "$DROPIN_DST")" ]; then
			ck_info "dropin" "installed and matches the rendered template ($DROPIN_DST)"
		else
			ck_info "dropin" "installed but DRIFTED from the rendered template ($DROPIN_DST)"
		fi
	elif [ -f "$DROPIN_DST" ]; then
		ck_info "dropin" "installed, shipped template unavailable for comparison"
	else
		ck_info "dropin" "NOT installed ($DROPIN_DST absent)"
	fi

	_foreign=$(foreign_dropins || true)
	if [ -n "$_foreign" ]; then
		printf '   foreign drop-ins (host-specific, NOT a supported input):\n'
		printf '%s\n' "$_foreign" | sed 's/^/     /'
	else
		ck_info "dropin-foreign" "none in $DROPIN_DIR"
	fi

	if [ -f "$CANARY_PATH" ]; then
		ck_info "canary" "$CANARY_PATH present, mode $(stat -c '%a %U:%G' "$CANARY_PATH" 2>/dev/null || echo unknown)"
	else
		ck_info "canary" "$CANARY_PATH absent (provision creates it)"
	fi

	if has aa-exec; then
		capture aa-exec -p "$PROFILE_NAME" -- /bin/true
		if [ "$CAP_RC" -eq 0 ]; then
			ck_info "apparmor.loaded" "profile '$PROFILE_NAME' IS loaded"
		else
			ck_info "apparmor.loaded" "profile '$PROFILE_NAME' is NOT loaded (provision loads it)"
		fi
	else
		ck_info "apparmor.loaded" "aa-exec absent: cannot probe the loaded profile set"
	fi

	for _u in maat-gov.service "maat-agent@.service"; do
		if has systemctl; then
			ck_info "state.$_u" "$(unit_state "$_u")"
		fi
	done

	for _i in maat-gov maat-agent; do
		if getent passwd "$_i" >/dev/null 2>&1; then
			ck_info "identity.$_i" "present (uid $(id -u "$_i" 2>/dev/null || echo '?'))"
		else
			ck_info "identity.$_i" "absent — units would fail to start; see native-runtime/containment/deploy/install.sh"
		fi
	done

	if has bwrap && has unshare; then
		ck_info "isolated.target" "$(bwrap --version 2>/dev/null | sed -n '1p') present; probe with: sh scripts/maat-containment.sh verify --level isolated"
	else
		ck_info "isolated.target" "bubblewrap absent"
	fi

	printf '\nSTATUS: report only — nothing was changed\n'
	return "$EX_OK"
}

# =============================================================================
#  rollback  (unprivileged-safe; never performs privileged teardown)
# =============================================================================
print_teardown_commands() {
	cat <<EOF
# --- privileged teardown commands for a HUMAN to run (never executed by tooling)
sudo install -d -m 0700 /var/backups/maat-teardown-\$(date -u +%Y%m%dT%H%M%SZ)
sudo systemctl stop maat-gov.service
sudo systemctl stop 'maat-agent@*.service'
sudo apparmor_parser -R $PROFILE_DST
sudo rm -f $DROPIN_DST
sudo rm -f $AGENT_UNIT_DST
sudo rm -f $GOV_UNIT_DST
sudo rm -f $PROFILE_DST
sudo systemctl daemon-reload
sudo systemctl reset-failed
# identities and /var/lib/maat state are intentionally NOT listed here:
# removing them is an owner-gated decision handled by
# native-runtime/containment/deploy/install.sh --rollback (state is preserved).
# --- end
EOF
}

do_rollback() {
	printf '== rollback (unprivileged-safe) ==\n'
	printf '   euid=%s\n' "$(id -u)"
	printf '\nREFUSED BY POLICY (this script never performs these):\n'
	printf '   - userdel / groupdel (identity teardown)\n'
	printf '   - rm /etc/apparmor.d/* (bulk removal of host policy)\n'
	printf '   - systemctl disable / systemctl stop\n'
	printf '\nThe following commands are printed for a human; nothing has been removed:\n\n'
	print_teardown_commands

	if [ "$PERFORM" = "1" ] || [ "$(id -u)" = "0" ]; then
		printf '\nROLLBACK: REFUSED — privileged containment teardown is a human-gated decision.\n'
		if [ "$(id -u)" = "0" ]; then
			printf '          (refusing because this process is root: the machine is the wrong place for this)\n'
		else
			printf '          (refusing despite --perform)\n'
		fi
		printf '          Re-run without --perform from a normal shell for the unprivileged-safe report.\n'
		return "$EX_CANNOT_ESTABLISH"
	fi

	printf '\nROLLBACK: nothing removed; %s\n' "$(printf 'privileged steps listed above')"
	return "$EX_OK"
}

# =============================================================================
#  main
# =============================================================================
while [ $# -gt 0 ]; do
	case "$1" in
	-h | --help)
		usage
		exit "$EX_OK"
		;;
	--level)
		[ $# -ge 2 ] || {
			printf 'error: --level needs a value (isolated|apparmor|all)\n' >&2
			exit "$EX_USAGE"
		}
		LEVEL=$2
		shift 2
		;;
	--level=*)
		LEVEL=${1#*=}
		shift
		;;
	--allow-foreign-dropins)
		ALLOW_FOREIGN=1
		shift
		;;
	--force)
		FORCE=1
		shift
		;;
	--perform)
		PERFORM=1
		shift
		;;
	--)
		shift
		break
		;;
	-*)
		printf 'error: unknown option: %s\n' "$1" >&2
		usage >&2
		exit "$EX_USAGE"
		;;
	*)
		if [ -n "$SUBCOMMAND" ]; then
			printf 'error: unexpected argument: %s\n' "$1" >&2
			exit "$EX_USAGE"
		fi
		SUBCOMMAND=$1
		shift
		;;
	esac
done

case "$LEVEL" in
isolated | apparmor | all) ;;
*)
	printf 'error: invalid --level: %s (expected isolated, apparmor or all)\n' "$LEVEL" >&2
	exit "$EX_USAGE"
	;;
esac

case "$SUBCOMMAND" in
preflight | provision | verify | status | rollback) ;;
"")
	printf 'error: no subcommand\n' >&2
	usage >&2
	exit "$EX_USAGE"
	;;
*)
	printf 'error: unknown subcommand: %s\n' "$SUBCOMMAND" >&2
	usage >&2
	exit "$EX_USAGE"
	;;
esac

setup_work
resolve_assets

case "$SUBCOMMAND" in
preflight) do_preflight || exit $? ;;
provision) do_provision ;;
verify) do_verify || exit $? ;;
status) do_status || exit $? ;;
rollback) do_rollback || exit $? ;;
esac
