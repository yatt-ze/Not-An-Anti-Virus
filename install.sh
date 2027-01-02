#!/bin/sh
# Installs a released navctl and writes the install receipt (§13, #250).
#
#   curl -fsSL https://raw.githubusercontent.com/yatt-ze/Not-An-Anti-Virus/main/install.sh | sh
#
# Environment:
#   NAV_VERSION        install X.Y.Z (no leading "v") instead of the latest release;
#                      on the nightly channel also X.Y.Z-nightly.YYYYMMDD[.N]
#   NAV_CHANNEL        nightly or stable; unset: keep the installed navctl's channel
#   NAV_INSTALL_DIR    install directory (default: $HOME/.local/bin)
#   NAV_FORCE=1        overwrite a navctl that this script did not install
#   NAV_MODIFY_PATH    1: add the install dir to PATH in ~/.zshrc or ~/.bash_profile
#                      without asking; 0: never; unset: ask when run in a terminal.
#                      Never a second file while an earlier install's edit remains.
#   NO_COLOR           disable colour
#   NAV_DOWNLOAD_BASE  tests only: replaces the release download URL (https or
#                      file); requires NAV_VERSION
#
# Variables go on the sh side of the pipe: curl -fsSL … | NAV_VERSION=1.2.3 sh
#
# All logic lives in functions and main runs on the last line, so a truncated
# download executes nothing.

set -eu

REPO=yatt-ze/Not-An-Anti-Virus
STABLE_SIGNER="https://github.com/$REPO/.github/workflows/release.yml@refs/heads/main"
NIGHTLY_SIGNER="https://github.com/$REPO/.github/workflows/nightly.yml@refs/heads/staging"
SCRIPT_URL="https://raw.githubusercontent.com/$REPO/main/install.sh"
REPORT_URL="https://github.com/$REPO/security/advisories/new"
MIN_GH="2.102.0"
MAX_LIST=4194304

WORK=
TMP_BIN=
TMP_RECEIPT=
MADE_DIR=
MADE_ROOT=
PREV_VERSION=
PREV_PATH_EDIT=
PATH_EDIT=
EXIST_NOTE=
CHANNEL=stable
# An explicit NAV_CHANNEL and NAV_INSTALL_DIR, repeated in the commands this
# script prints.
KEEP_CHANNEL=
KEEP_DIR=
# Contract with `navctl uninstall` (§13): it matches this line exactly.
PATH_MARKER="# Added by the NAV installer; navctl uninstall removes it"

# Symbols and colour only on a terminal; plain ASCII otherwise.
setup_style() {
    TICK=- DOT=- ARROW='->'
    B='' DIM='' CYN='' Z='' GRN='' YEL='' ERR='' ECY='' ERZ=''
    if [ -t 1 ]; then
        TICK='✓' DOT='·' ARROW='→'
        if [ -z "${NO_COLOR:-}" ]; then
            esc=$(printf '\033')
            B="${esc}[1m" DIM="${esc}[2m" CYN="${esc}[36m" Z="${esc}[0m" GRN="${esc}[32m" YEL="${esc}[33m"
        fi
    fi
    if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
        esc=$(printf '\033')
        ERR="${esc}[1m${esc}[31m" ECY="${esc}[36m" ERZ="${esc}[0m"
    fi
}

# die MESSAGE [HINT]: one error line, then what to do next.
die() {
    printf '%serror:%s %s\n' "$ERR" "$ERZ" "$1" >&2
    [ -z "${2:-}" ] || printf '%s\n' "$2" >&2
    exit 1
}

# bad_download MESSAGE [ADVICE]: the release failed a check; says where to report it.
bad_download() {
    _advice="Don't use this download; please report it at:"
    [ -z "${2:-}" ] || _advice=$2
    die "$1" "Nothing was changed. $_advice
  $ECY$REPORT_URL$ERZ"
}

step() {
    printf '  %s%s%s %s\n' "$GRN" "$TICK" "$Z" "$1"
}

note() {
    printf '  %s%s%s %s\n' "$YEL" "$DOT" "$Z" "$1"
}

# Prints $1 with a leading home directory shown as ~.
pretty() {
    case $1 in
        "$HOME"/*) printf '%s/%s' '~' "${1#"$HOME"/}" ;;
        "$HOME_CANON"/*) printf '%s/%s' '~' "${1#"$HOME_CANON"/}" ;;
        *) printf '%s' "$1" ;;
    esac
}

cleanup() {
    [ -z "$TMP_BIN" ] || rm -f "$TMP_BIN"
    [ -z "$TMP_RECEIPT" ] || rm -f "$TMP_RECEIPT"
    [ -z "$WORK" ] || rm -rf "$WORK"
    [ -z "$MADE_DIR" ] || drop_made_dirs
}

# Creates install dir $1 if missing, and has cleanup remove what it made.
make_dir() {
    [ ! -d "$1" ] || return 0
    # A path with a `..` is not cleaned up: past it, mkdir can end at a
    # directory that was already there.
    case $1/ in
        */../*) ;;
        *)
            _up=$(dirname "$1")
            while [ ! -e "$_up" ]; do _up=$(dirname "$_up"); done
            # By its real path, so a symlink changed later can't redirect cleanup.
            if phys_dir "$_up"; then
                check_path_chars "install path" "$PHYS"
                MADE_ROOT=$PHYS
                MADE_DIR=$PHYS/${1#"$_up"}
            fi
            ;;
    esac
    mkdir -p "$1" || die "cannot create $1" "Choose another NAV_INSTALL_DIR."
}

# Removes $MADE_DIR and its parents below $MADE_ROOT, each only if empty. One
# that can't be removed doesn't end it: mkdir may have made only the parents.
drop_made_dirs() {
    _made=$MADE_DIR
    while [ "$_made" != "$MADE_ROOT" ] && [ "$_made" != / ]; do
        rmdir "$_made" 2>/dev/null || :
        _made=$(dirname "$_made") || return 0
    done
}

# Exactly X.Y.Z, digits only.
valid_version() {
    case $1 in
        '' | *[!0-9.]* | .* | *. | *..*) return 1 ;;
    esac
    _ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086
    set -- $1
    IFS=$_ifs
    [ $# -eq 3 ]
}

# True if the version $1 is at least $2 (both valid X.Y.Z).
version_ge() {
    _ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086
    set -- $1 $2
    IFS=$_ifs
    [ "$1" -gt "$4" ] && return 0
    [ "$1" -lt "$4" ] && return 1
    [ "$2" -gt "$5" ] && return 0
    [ "$2" -lt "$5" ] && return 1
    [ "$3" -ge "$6" ]
}

# Exactly X.Y.Z, each short enough for [ -gt ] (navctl allows up to u64).
valid_stable() {
    valid_version "$1" || return 1
    _ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086
    set -- $1
    IFS=$_ifs
    [ ${#1} -le 18 ] && [ ${#2} -le 18 ] && [ ${#3} -le 18 ]
}

# Exactly X.Y.Z-nightly.YYYYMMDD[.N], N from 2 to navctl's u32 limit (§13).
valid_nightly() {
    case $1 in *-nightly.*) ;; *) return 1 ;; esac
    valid_stable "${1%%-*}" || return 1
    _rest=${1#*-nightly.}
    [ "$1" = "${1%%-*}-nightly.$_rest" ] || return 1
    case $_rest in
        *.*)
            _build=${_rest#*.}
            case $_build in '' | 0* | *[!0-9]*) return 1 ;; esac
            [ ${#_build} -le 10 ] && [ "$_build" -ge 2 ] && [ "$_build" -le 4294967295 ] || return 1
            ;;
    esac
    _date=${_rest%%.*}
    case $_date in *[!0-9]*) return 1 ;; esac
    case $_date in
        ????0[1-9]?? | ????1[0-2]??) ;;
        *) return 1 ;;
    esac
    case $_date in
        ??????0[1-9] | ??????[12][0-9] | ??????3[01]) ;;
        *) return 1 ;;
    esac
}

valid_release() {
    valid_stable "$1" || valid_nightly "$1"
}

# Prints valid release $1 as six numbers that order it (§13): a nightly sorts
# before the stable release of its base version.
release_key() {
    case $1 in
        *-*)
            _rest=${1#*-nightly.}
            case $_rest in
                *.*) _tail="0 ${_rest%%.*} ${_rest#*.}" ;;
                *) _tail="0 $_rest 1" ;;
            esac
            ;;
        *) _tail="1 0 0" ;;
    esac
    # Without leading zeros, which some shells read as octal.
    printf '%s %s\n' "${1%%-*}" "$_tail" | tr . ' ' | awk '{ for (i = 1; i <= NF; i++) sub(/^0+/, "", $i)
        for (i = 1; i <= 6; i++) printf "%s ", ($i == "" ? 0 : $i) }'
}

# True if valid release $1 sorts after $2.
newer_release() {
    # shellcheck disable=SC2046
    set -- $(release_key "$1") $(release_key "$2")
    for _i in 1 2 3 4 5 6; do
        [ "$1" -gt "$7" ] && return 0
        [ "$1" -lt "$7" ] && return 1
        shift
    done
    return 1
}

# Rejects characters that would need escaping in the receipt's JSON.
check_path_chars() {
    case $2 in
        *'"'* | *\\*) die "$1 contains a quote or backslash" "Choose a path without quotes or backslashes." ;;
    esac
    _bad=$(printf '%s' "$2" | LC_ALL=C tr -d '[:print:]' | wc -c)
    [ "$_bad" -eq 0 ] || die "$1 contains a control or non-ASCII character" "Choose a path of plain ASCII characters."
}

# Like check_path_chars, but returns 1 instead of exiting.
path_chars_ok() {
    (check_path_chars x "$1") >/dev/null 2>&1
}

check_platform() {
    _os=$(uname -s)
    [ "$_os" = Darwin ] || die "navctl is macOS-only (detected $_os)" "Build from source instead: https://github.com/yatt-ze/Not-An-Anti-Virus/blob/main/docs/usage.md#build-from-source"
    [ "$(id -u)" -ne 0 ] || die "this script must not run as root" "Rerun it as your normal user; it never needs sudo."
}

detect_target() {
    case $(uname -m) in
        arm64) echo aarch64-apple-darwin ;;
        x86_64)
            if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
                echo aarch64-apple-darwin # Rosetta shell on an Apple silicon Mac
            else
                echo x86_64-apple-darwin
            fi
            ;;
        *) die "unsupported architecture ($(uname -m))" "navctl ships for arm64 and x86_64 Macs. Build from source instead." ;;
    esac
}

# Sets CHANNEL from NAV_CHANNEL, else from the receipt if it names install path
# $1, else stable (§13).
pick_channel() {
    if [ -n "${NAV_CHANNEL:-}" ]; then
        CHANNEL=$NAV_CHANNEL
        KEEP_CHANNEL="NAV_CHANNEL=$NAV_CHANNEL "
        return
    fi
    [ -f "$RECEIPT" ] || return 0
    grep -Fxq "  \"binary_path\": \"$1\"," "$RECEIPT" || return 0
    case $(grep '^ *"channel"' "$RECEIPT") in
        '' | '  "channel": "stable",') ;;
        '  "channel": "nightly",') CHANNEL=nightly ;;
        *) die "the install receipt names a channel this script doesn't know" "Nothing was changed. Choose one:
  ${ECY}curl -fsSL $SCRIPT_URL | ${KEEP_DIR}NAV_CHANNEL=stable sh$ERZ
  ${ECY}curl -fsSL $SCRIPT_URL | ${KEEP_DIR}NAV_CHANNEL=nightly sh$ERZ" ;;
    esac
}

# True if file $1 is strictly valid JSON, given that plutil could parse it:
# plutil also takes comments and trailing commas. Reduces every value to 0.
strict_json() {
    _left=$(LC_ALL=C sed -E -e 's/\\(["\\/bfnrt]|u[0-9A-Fa-f]{4})//g' -e 's/"[^"\\[:cntrl:]]*"/"/g' "$1" |
        LC_ALL=C tr -d ' \t\r\n' |
        LC_ALL=C sed -E -e 's/-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][-+]?[0-9]+)?|true|false|null/0/g' \
            -e ':a' -e 's/\[(["0](,["0])*)?\]|\{(":["0](,":["0])*)?\}/0/g' -e 'ta')
    [ "$_left" = 0 ]
}

# Prints the newest release on the nightly channel: nightly, stable or release
# candidate. Asks unauthenticated and without .curlrc, so GitHub lists no
# drafts; one listed anyway is skipped, as navctl does.
latest_nightly() {
    _list=$WORK/releases.json
    _st=0
    curl -q --proto '=https' --tlsv1.2 --connect-timeout 20 --max-time 60 --max-filesize "$MAX_LIST" \
        -H 'Accept: application/vnd.github+json' -fsSL -o "$_list" \
        "https://api.github.com/repos/$REPO/releases?per_page=30" 2>/dev/null || _st=$?
    # 63: curl stopped at --max-filesize.
    if [ "$_st" -eq 63 ] || { [ "$_st" -eq 0 ] && [ "$(wc -c <"$_list")" -gt "$MAX_LIST" ]; }; then
        die "GitHub's release list is too large" "Nothing was changed. Try again later."
    fi
    [ "$_st" -eq 0 ] ||
        die "could not look up releases on GitHub (it limits lookups to 60 an hour)" "Nothing was changed. Check your connection, and wait a while if it keeps failing."
    # plutil also takes property lists and objects.
    _first=$(LC_ALL=C tr -d ' \t\r\n' <"$_list" | head -c 1)
    _err=$(plutil -type 0 "$_list" 2>&1 >/dev/null) || :
    case $_first$_err in
        '['*"JSON error"*) _first= ;;
    esac
    { [ "$_first" = '[' ] && strict_json "$_list"; } ||
        die "GitHub's release list could not be read" "Nothing was changed. Try again later."
    _best=
    _n=0
    while [ "$_n" -lt 30 ] && plutil -type "$_n" "$_list" >/dev/null 2>&1; do
        _at=$_n
        _n=$((_n + 1))
        if _type=$(plutil -type "$_at.draft" "$_list" 2>/dev/null); then
            [ "$_type" = bool ] || continue
            [ "$(plutil -extract "$_at.draft" raw -o - "$_list" 2>/dev/null)" = false ] || continue
        fi
        # The x keeps a newline that ends the tag, which makes it invalid.
        _tag=$(plutil -extract "$_at.tag_name" raw -expect string -o - "$_list" 2>/dev/null && printf x) || continue
        _tag=${_tag%?x}
        case $_tag in v*) _tag=${_tag#v} ;; *) continue ;; esac
        valid_release "$_tag" || continue
        if [ -z "$_best" ] || newer_release "$_tag" "$_best"; then _best=$_tag; fi
    done
    [ -n "$_best" ] ||
        die "GitHub lists no release this script can install" "Nothing was changed. Try again later."
    echo "$_best"
}

# Checks NAV_VERSION, if set, before any network traffic.
check_pin() {
    [ -n "${NAV_VERSION:-}" ] || return 0
    if valid_nightly "$NAV_VERSION"; then
        [ "$CHANNEL" = nightly ] ||
            die "navctl $NAV_VERSION is a nightly build" "To install it, set NAV_CHANNEL=nightly as well."
    elif ! valid_stable "$NAV_VERSION"; then
        die "NAV_VERSION must look like 1.2.3" "Use digits only, with no leading 'v'."
    fi
}

resolve_version() {
    if [ -n "${NAV_VERSION:-}" ]; then
        echo "$NAV_VERSION"
        return
    fi
    if [ "$CHANNEL" = nightly ]; then
        latest_nightly
        return
    fi
    _url=$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' \
        "https://github.com/$REPO/releases/latest" 2>/dev/null) ||
        die "could not look up the latest release" "Check your connection and try again."
    _tag=${_url##*/}
    valid_stable "${_tag#v}" ||
        die "unexpected latest-release URL" "Pin a version instead:
  ${ECY}curl -fsSL $SCRIPT_URL | ${KEEP_DIR}${KEEP_CHANNEL}NAV_VERSION=X.Y.Z sh$ERZ"
    echo "${_tag#v}"
}

fetch() {
    curl --proto "$PROTO" --tlsv1.2 -fsSL -o "$2" "$BASE/$1" 2>/dev/null ||
        die "could not download $1" "Nothing was changed. Check your connection and try again."
}

# The SHA256SUMS line for the asset must appear once and match the archive.
verify_checksum() {
    _count=$(awk -v a="$1" 'NF == 2 && $2 == a' "$WORK/SHA256SUMS" | wc -l)
    [ "$_count" -eq 1 ] ||
        bad_download "SHA256SUMS must list $1 exactly once"
    _want=$(awk -v a="$1" 'NF == 2 && $2 == a { print $1 }' "$WORK/SHA256SUMS")
    _got=$(shasum -a 256 "$WORK/$1" | awk '{ print $1 }')
    if [ -z "$_got" ] || [ "$_want" != "$_got" ]; then
        bad_download "checksum mismatch for $1" "Try again, and if it keeps happening, report it at:"
    fi
    step "Verified SHA-256 checksum"
}

# Checks archive $1's attestation; version $2 decides which workflow must have
# signed it, so a nightly can't pass as a stable release (§13).
verify_attestation() {
    _signer=$STABLE_SIGNER
    if valid_nightly "$2"; then _signer=$NIGHTLY_SIGNER; fi
    _why=
    if ! command -v gh >/dev/null 2>&1; then
        _why="install gh $MIN_GH+ to enable it"
    else
        _line=$(gh --version 2>/dev/null | sed -n 1p) || _line=
        _g='' _v='' _ghver='' _rest=''
        read -r _g _v _ghver _rest <<EOT || true
$_line
EOT
        if [ "$_g" != gh ] || [ "$_v" != version ] || ! valid_version "$_ghver"; then
            _why="needs a stable gh $MIN_GH+"
        elif ! version_ge "$_ghver" "$MIN_GH"; then
            _why="gh $_ghver is older than $MIN_GH"
        elif ! gh auth status >/dev/null 2>&1; then
            _why="run gh auth login to enable it"
        fi
    fi
    if [ -n "$_why" ]; then
        note "Skipped build attestation check ($_why)"
        return
    fi
    gh attestation verify "$WORK/$1" --repo "$REPO" --cert-identity "$_signer" >/dev/null 2>&1 ||
        die "could not verify the build attestation for $1" "Nothing was changed. Check gh auth status and your network, then try again; if it keeps failing, report it at:
  $ECY$REPORT_URL$ERZ"
    step "Verified build attestation"
}

# Unpacks navctl into $WORK/stage and checks that it reports version $1.
extract_and_check() {
    [ "$(tar -tzf "$WORK/$2" 2>/dev/null)" = navctl ] ||
        bad_download "unexpected contents in $2"
    mkdir "$WORK/stage"
    tar -xzf "$WORK/$2" -C "$WORK/stage" navctl 2>/dev/null ||
        die "could not extract $2" "Nothing was changed."
    if [ ! -f "$WORK/stage/navctl" ] || [ -L "$WORK/stage/navctl" ]; then
        bad_download "navctl in $2 is not a regular file"
    fi
    chmod 755 "$WORK/stage/navctl"
    _got=$("$WORK/stage/navctl" --version 2>/dev/null) ||
        die "the downloaded navctl does not run" "Nothing was changed."
    [ "$_got" = "navctl $1" ] ||
        bad_download "downloaded navctl reports '$_got', expected 'navctl $1'"
}

# Refuses to replace a navctl this script did not install, unless NAV_FORCE=1.
# Sets PREV_VERSION (managed installs) and EXIST_NOTE.
check_existing() {
    { [ -e "$1" ] || [ -L "$1" ]; } || return 0
    [ ! -d "$1" ] || die "$1 is a directory" "Remove it or choose another NAV_INSTALL_DIR."
    if [ -f "$RECEIPT" ] && grep -Fxq "  \"binary_path\": \"$1\"," "$RECEIPT"; then
        PREV_VERSION=$(sed -n 's/^  "version": "\(.*\)",$/\1/p' "$RECEIPT")
        _old=$(sed -n 's/^  "binary_sha256": "\(.*\)",$/\1/p' "$RECEIPT")
        _now=$(shasum -a 256 "$1" 2>/dev/null | awk '{ print $1 }') || _now=
        if [ -n "$_now" ] && [ "$_now" != "$_old" ]; then
            EXIST_NOTE="$(pretty "$1") was modified since it was installed; replacing it"
        fi
    elif [ "${NAV_FORCE:-}" = 1 ]; then
        EXIST_NOTE="Replacing a navctl this script didn't install (NAV_FORCE=1)"
    else
        die "$(pretty "$1") already exists and wasn't installed by this script" "Remove it, or replace it with:
  ${ECY}curl -fsSL $SCRIPT_URL | ${KEEP_DIR}NAV_FORCE=1 ${KEEP_CHANNEL}sh$ERZ"
    fi
}

# Keeps the receipt's path_edit for install path $1, even if navctl itself was
# deleted: the PATH line it names may be what keeps the dir on PATH.
carry_path_edit() {
    if [ -f "$RECEIPT" ] && grep -Fxq "  \"binary_path\": \"$1\"," "$RECEIPT"; then
        PREV_PATH_EDIT=$(sed -n 's/^  "path_edit": "\(.*\)"$/\1/p' "$RECEIPT")
        path_chars_ok "$PREV_PATH_EDIT" || PREV_PATH_EDIT=
        PATH_EDIT=$PREV_PATH_EDIT
    fi
}

# Copies into the target directory, then renames over any existing navctl.
place_binary() {
    TMP_BIN=$(mktemp "$1/.navctl.XXXXXX") ||
        die "cannot write to $1" "Check the directory's permissions, or choose another NAV_INSTALL_DIR."
    cp "$WORK/stage/navctl" "$TMP_BIN"
    chmod 755 "$TMP_BIN"
    mv -f "$TMP_BIN" "$2"
    TMP_BIN=
}

# write_receipt VERSION TARGET BINARY SHA256 PATH_EDIT CHANNEL
write_receipt() {
    _rdir=$(dirname "$RECEIPT")
    if [ ! -d "$_rdir" ]; then
        mkdir -p "$(dirname "$_rdir")"
        mkdir -m 700 "$_rdir"
    fi
    TMP_RECEIPT=$(umask 077 && mktemp "$_rdir/.receipt.XXXXXX") ||
        die "navctl was installed but the receipt could not be written" "Check that $_rdir is writable, then rerun this script."
    # Same layout as serde_json::to_string_pretty, so navctl rewrites match.
    if [ -n "$5" ]; then _edit="\"$5\""; else _edit=null; fi
    # Only nightly is recorded, so stable receipts keep their bytes.
    _chan=
    if [ "$6" = nightly ]; then _chan='  "channel": "nightly",
'; fi
    printf '{\n  "schema": 1,\n  "version": "%s",\n  "target": "%s",\n  "binary_path": "%s",\n  "binary_sha256": "%s",\n%s  "path_edit": %s\n}\n' \
        "$1" "$2" "$3" "$4" "$_chan" "$_edit" >"$TMP_RECEIPT"
    mv -f "$TMP_RECEIPT" "$RECEIPT"
    TMP_RECEIPT=
}

# Sets PVAL to $1 (the directory as the user gave it) as it goes in a startup file.
path_value() {
    if [ -z "${NAV_INSTALL_DIR:-}" ] || [ "$1" = "$HOME/.local/bin" ]; then
        # Literal $HOME, for the user's startup file.
        # shellcheck disable=SC2016
        PVAL='$HOME/.local/bin'
    else
        PVAL=$(printf '%s' "$1" | sed 's/[$`]/\\&/g')
    fi
}

# Prints how to put $1 on PATH; "nointro" skips the "isn't on your PATH" sentence.
# $3, if set, is the startup file to name instead of the shell's usual one.
path_hint() {
    path_value "$1"
    _line="export PATH=\"$PVAL:\$PATH\""
    _then="Then open a new terminal."
    case $(basename "${SHELL:-}") in
        zsh) _how="Add this line to ~/.zshrc:" ;;
        bash) _how="Add this line to ~/.bash_profile:" ;;
        fish)
            _how="To add it, run:"
            _line="fish_add_path \"$PVAL\""
            _then=
            ;;
        *) _how="Add this line to your shell's startup file:" ;;
    esac
    [ -z "${3:-}" ] || _how="Add this line to $(pretty "$3"):"
    if [ "${2:-}" = nointro ]; then
        printf '%s\n  %s%s%s\n' "$_how" "$CYN" "$_line" "$Z"
    else
        printf "%s isn't on your PATH yet. %s\n  %s%s%s\n" "$(pretty "$1")" "$_how" "$CYN" "$_line" "$Z"
    fi
    [ -z "$_then" ] || printf '%s\n' "$_then"
    printf '\n'
}

# True if file $1 has the marker line directly followed by line $2.
rc_has_block() {
    [ -f "$1" ] || return 1 # a FIFO would block the read
    grep -Fx -A1 -- "$PATH_MARKER" "$1" 2>/dev/null | grep -Fxq -- "$2"
}

# Appends the marker and line $2 to file $1, first ending an unterminated last line.
append_block() {
    _sep=
    if [ -s "$1" ] && [ -n "$(tail -c 1 "$1" 2>/dev/null)" ]; then
        _sep='
'
    fi
    printf '%s%s\n%s\n' "$_sep" "$PATH_MARKER" "$2" 2>/dev/null >>"$1"
}

# Sets PHYS to directory $1 with every symlink resolved; fails if it can't be
# entered. The x keeps a trailing newline in a name, which $(...) would strip.
phys_dir() {
    PHYS=$(cd -P "$1" 2>/dev/null && pwd -P && printf x) || return 1
    PHYS=${PHYS%?x}
}

# True if `navctl uninstall` could undo an append to startup file $1; else sets
# RC_WHY. Uses its checks, and requires the user to own an existing file even
# without sudo. A missing file is fine: the append creates it.
rc_editable() {
    _dir=$(dirname "$1")
    if [ ! -d "$_dir" ]; then
        RC_WHY="its folder doesn't exist"
        return 1
    fi
    phys_dir "$_dir" || {
        RC_WHY="its folder can't be checked"
        return 1
    }
    case $PHYS/ in
        "$HOME_CANON"/*) ;;
        *)
            RC_WHY="it is outside your home folder"
            return 1
            ;;
    esac
    # macOS-only script, and every /bin/sh macOS can select (bash, dash, zsh) has test -O.
    # shellcheck disable=SC3067
    if [ -L "$1" ]; then
        RC_WHY="it is a symlink"
    elif [ ! -e "$1" ]; then
        return 0
    elif [ ! -f "$1" ]; then
        RC_WHY="it isn't a regular file"
    elif [ ! -O "$1" ]; then
        RC_WHY="it belongs to another user"
    else
        return 0
    fi
    return 1
}

# Sets PREV_STATE for $1, the startup file an earlier install edited: gone (no
# block left to undo), held (marker present) or unknown (couldn't check).
prev_edit_state() {
    PREV_STATE=unknown
    if [ -f "$1" ]; then
        _st=0
        grep -Fxq -- "$PATH_MARKER" "$1" 2>/dev/null || _st=$?
        case $_st in
            0) PREV_STATE=held ;;
            1) PREV_STATE=gone ;;
        esac
    elif [ ! -e "$1" ] && [ ! -L "$1" ] && (cd "$(dirname "$1")") 2>/dev/null; then
        PREV_STATE=gone
    fi
}

# Keeps an earlier install's PATH edit in $PREV_PATH_EDIT instead of adding
# a second one to $2: the receipt names one file, which uninstall undoes (§13).
keep_prev_edit() {
    if rc_has_block "$2" "$3"; then
        note "$(pretty "$1") is already added to PATH in $(pretty "$2")"
        printf 'Open a new terminal to start using navctl.\n\n'
        return
    fi
    if [ "$PREV_STATE" = held ]; then
        note "An earlier install added $(pretty "$1") to PATH in $(pretty "$PREV_PATH_EDIT"); not editing a second file"
    else
        note "Couldn't check the PATH line an earlier install added to $(pretty "$PREV_PATH_EDIT"); not editing a second file"
    fi
    path_hint "$1" nointro "$2"
}

# Reports that startup file $2 already puts $1 on PATH. True if it may be
# recorded; else says why uninstall won't remove the line, unless the receipt
# already names $2 (§13): then uninstall decides.
block_held() {
    _why=
    if rc_editable "$2"; then
        _held=0
    else
        _held=1
        [ "$PATH_EDIT" = "$2" ] || _why="; navctl uninstall won't remove that line: $RC_WHY"
    fi
    note "$(pretty "$1") is already added to PATH in $(pretty "$2")$_why"
    printf 'Open a new terminal to start using navctl.\n\n'
    return $_held
}

# Puts $1 on PATH in the user's zsh or bash startup file, after asking
# unless NAV_MODIFY_PATH says otherwise; else prints how. Sets PATH_EDIT.
# While an earlier install's edit in another file remains, only prints how.
offer_path() {
    _mode=${NAV_MODIFY_PATH:-}
    _rc=
    case $(basename "${SHELL:-}") in
        zsh) _rc=${ZDOTDIR:-$HOME}/.zshrc ;;
        bash) _rc=$HOME/.bash_profile ;;
    esac
    case $_rc in
        /*) path_chars_ok "$_rc" || _rc= ;;
        *) _rc= ;;
    esac
    if [ -z "$_rc" ]; then
        path_hint "$1" "" "$_rc"
        return
    fi
    path_value "$1"
    _export="export PATH=\"$PVAL:\$PATH\""
    if [ "$_mode" = 0 ]; then
        # Edits are off, but a block already there is reported, not re-suggested.
        if rc_has_block "$_rc" "$_export"; then
            block_held "$1" "$_rc" || :
        else
            path_hint "$1" "" "$_rc"
        fi
        return
    fi
    if [ -n "$PREV_PATH_EDIT" ] && [ "$PREV_PATH_EDIT" != "$_rc" ]; then
        prev_edit_state "$PREV_PATH_EDIT"
        if [ "$PREV_STATE" != gone ]; then
            keep_prev_edit "$1" "$_rc" "$_export"
            return
        fi
    fi
    if rc_has_block "$_rc" "$_export"; then
        if block_held "$1" "$_rc"; then PATH_EDIT=$_rc; fi
        return
    fi
    if ! rc_editable "$_rc"; then
        note "Not changing $(pretty "$_rc") automatically: $RC_WHY"
        path_hint "$1" nointro "$_rc"
        return
    fi
    _asked=
    _yes=
    if [ "$_mode" = 1 ]; then
        _yes=1
    elif [ -t 1 ] && (: </dev/tty) 2>/dev/null; then
        # Never stdin: under curl | sh it is the script itself.
        printf "%s%s isn't on your PATH yet. Add it to %s?%s [Y/n] " "$B" "$(pretty "$1")" "$(pretty "$_rc")" "$Z"
        _asked=1
        _ans=n
        if read -r _ans 2>/dev/null </dev/tty; then
            case $(printf '%s' "$_ans" | tr '[:upper:]' '[:lower:]') in
                '' | y | yes) _yes=1 ;;
            esac
        else
            printf '\n'
        fi
    else
        path_hint "$1" "" "$_rc"
        return
    fi
    if [ -z "$_yes" ]; then
        path_hint "$1" nointro "$_rc"
    elif ! rc_editable "$_rc"; then
        # Replaced while the prompt was open.
        note "Not changing $(pretty "$_rc") automatically: $RC_WHY"
        path_hint "$1" nointro "$_rc"
    elif append_block "$_rc" "$_export"; then
        step "Added $(pretty "$1") to PATH in $(pretty "$_rc")"
        printf 'Open a new terminal to start using navctl.\n\n'
        PATH_EDIT=$_rc
    else
        note "Couldn't change $(pretty "$_rc")"
        if [ -n "$_asked" ]; then path_hint "$1" nointro "$_rc"; else path_hint "$1" "" "$_rc"; fi
    fi
}

# For install dir $1 containing a colon, which no PATH entry can: prints how to
# run binary $2 by its full path, in place of the PATH steps and footer.
colon_hint() {
    _q="'$(printf '%s' "$2" | sed "s/'/'\\\\''/g")'"
    printf "%s!%s %s contains a colon, which separates PATH entries, so it can't go on PATH.\n" "$YEL" "$Z" "$(pretty "$1")"
    printf 'Get started: %s%s scan <file or .app>%s  (%s%s --help%s for more)\n' "$CYN" "$_q" "$Z" "$CYN" "$_q" "$Z"
}

# Warns when another navctl earlier on PATH would run instead of the one in $1.
shadow_hint() {
    _first=$(command -v navctl 2>/dev/null) || return 0
    _fdir=$(cd "$(dirname "$_first")" 2>/dev/null && pwd -P) || return 0
    [ "$_fdir" != "$1" ] || return 0
    case $_fdir in
        */.cargo/bin | "${CARGO_HOME:-$HOME/.cargo}/bin") _fix="Remove it with ${CYN}cargo uninstall navctl${Z}, or" ;;
        *) _fix="Remove it, or" ;;
    esac
    printf '%s!%s %s comes first on your PATH, so it runs instead.\n' "$YEL" "$Z" "$(pretty "$_fdir/navctl")"
    printf '  %s put %s earlier in your PATH.\n\n' "$_fix" "$(pretty "$1")"
}

main() {
    setup_style
    check_platform
    HOME=${HOME:-}
    [ -n "$HOME" ] || die "HOME is not set" "Set HOME to your home directory and rerun."
    case $HOME in
        /*) ;;
        *) die "HOME must be an absolute path (got $HOME)" "Set HOME to your home directory and rerun." ;;
    esac
    check_path_chars HOME "$HOME"
    HOME_CANON=$HOME
    if phys_dir "$HOME"; then HOME_CANON=$PHYS; fi
    RECEIPT=$HOME/.local/share/nav/install-receipt.json

    case ${NAV_MODIFY_PATH:-} in
        '' | 0 | 1) ;;
        *) die "NAV_MODIFY_PATH must be 1 or 0" "Leave it unset to be asked." ;;
    esac
    case ${NAV_CHANNEL:-} in
        '' | nightly | stable) ;;
        *) die "NAV_CHANNEL must be nightly or stable" "Leave it unset to keep the installed navctl's channel." ;;
    esac
    if [ -n "${NAV_DOWNLOAD_BASE:-}" ] && [ -z "${NAV_VERSION:-}" ]; then
        die "NAV_DOWNLOAD_BASE requires NAV_VERSION" "Set NAV_VERSION as well."
    fi
    target=$(detect_target)
    dir=${NAV_INSTALL_DIR:-$HOME/.local/bin}
    case $dir in
        /*) ;;
        # A relative dir would put a cwd-dependent entry on PATH.
        *) die "NAV_INSTALL_DIR must be an absolute path (got $dir)" "Use a full path, such as \$HOME/bin." ;;
    esac
    check_path_chars NAV_INSTALL_DIR "$dir"
    [ -z "${NAV_INSTALL_DIR:-}" ] || KEEP_DIR="NAV_INSTALL_DIR='$(printf '%s' "$dir" | sed "s/'/'\\\\''/g")' "
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    trap 'exit 129' HUP
    # A deleted install dir is created now, so its receipt can be matched by
    # the real path; a run that then fails removes it again.
    [ ! -f "$RECEIPT" ] || make_dir "$dir"
    checked=
    if [ -d "$dir" ]; then
        canon=$(cd "$dir" && pwd -P) || die "cannot enter $dir" "Check its permissions."
        check_path_chars "install path" "$canon"
        checked=$canon/navctl
    fi
    pick_channel "$checked"
    # Refuse an unmanaged navctl before any network traffic.
    [ -z "$checked" ] || check_existing "$checked"
    check_pin

    WORK=$(mktemp -d "${TMPDIR:-/tmp}/nav-install.XXXXXX") ||
        die "cannot create a temp directory" "Check that TMPDIR is writable."
    version=$(resolve_version)

    if [ -n "${NAV_DOWNLOAD_BASE:-}" ]; then
        BASE=$NAV_DOWNLOAD_BASE # tests only
        PROTO='=https,file'
    else
        BASE=https://github.com/$REPO/releases/download/v$version
        PROTO='=https'
    fi

    case $target in
        aarch64-*) chip="Apple silicon" ;;
        *) chip="Intel" ;;
    esac
    _on=
    [ "$CHANNEL" = stable ] || _on=" (nightly channel)"
    printf '%sInstalling navctl %s%s for %s%s %s(%s)%s\n' "$B" "$version" "$_on" "$chip" "$Z" "$DIM" "$target" "$Z"
    asset=navctl-$version-$target.tar.gz
    fetch "$asset" "$WORK/$asset"
    fetch SHA256SUMS "$WORK/SHA256SUMS"
    _size=$(wc -c <"$WORK/$asset" | awk '{ printf "%.1f MB", $1 / 1000000 }')
    step "Downloaded ${DIM}($_size)${Z}"
    verify_checksum "$asset"
    verify_attestation "$asset" "$version"
    extract_and_check "$version" "$asset"
    [ -z "$EXIST_NOTE" ] || note "$EXIST_NOTE"

    # Already checked: if it's gone now, something else moved it.
    [ -z "$checked" ] || [ -d "$dir" ] || die "$dir changed while installing" "Nothing was installed. Run the script again."
    make_dir "$dir"
    canon=$(cd "$dir" && pwd -P) || die "cannot enter $dir" "Check its permissions."
    check_path_chars "install path" "$canon"
    dest=$canon/navctl
    [ -z "$checked" ] || [ "$dest" = "$checked" ] || die "$dir changed while installing" "Nothing was installed. Run the script again."
    carry_path_edit "$dest"
    place_binary "$canon" "$dest"
    sha=$(shasum -a 256 "$dest" | awk '{ print $1 }')
    write_receipt "$version" "$target" "$dest" "$sha" "$PATH_EDIT" "$CHANNEL"

    if [ -z "$PREV_VERSION" ]; then
        result="Installed navctl $version"
    elif [ "$PREV_VERSION" = "$version" ]; then
        result="Reinstalled navctl $version"
    elif valid_release "$PREV_VERSION" && newer_release "$PREV_VERSION" "$version"; then
        result="Downgraded navctl $PREV_VERSION $ARROW $version"
    else
        result="Updated navctl $PREV_VERSION $ARROW $version"
    fi
    printf '%s%s%s in %s\n\n' "$B" "$result" "$Z" "$(pretty "$canon")"
    case $dir in
        *:*)
            colon_hint "$dir" "$dest"
            return
            ;;
    esac
    case ":${PATH:-}:" in
        *":$dir:"* | *":$canon:"*) shadow_hint "$canon" ;;
        *) offer_path "$dir" ;;
    esac
    if [ "$PATH_EDIT" != "$PREV_PATH_EDIT" ]; then
        write_receipt "$version" "$target" "$dest" "$sha" "$PATH_EDIT" "$CHANNEL"
    fi
    printf 'Get started: %snavctl scan <file or .app>%s  (%snavctl --help%s for more)\n' "$CYN" "$Z" "$CYN" "$Z"
}

main "$@"
