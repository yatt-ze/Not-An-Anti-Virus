#!/usr/bin/env bash
# Seeds each fuzz target's corpus (fuzz/corpus/<target>, gitignored) from
# the committed vectors; an empty corpus spends the run rediscovering magic
# numbers. Run from crates/nav-core. Seeds are named by content hash, as
# libFuzzer names its own, so same-named vectors (bomb.in, Info.plist)
# don't overwrite each other. Fails if a required seed set is missing.
set -euo pipefail
scratch=$(mktemp -d)
trap 'rm -rf -- "${scratch}"' EXIT
# Fails if no sources are named, so a vanished seed set is caught even
# when a restored corpus already holds inputs for the target.
seed() {
  local target=$1; shift
  if (( $# == 0 )); then
    echo "${target}: no seed sources found" >&2
    return 1
  fi
  mkdir -p "fuzz/corpus/${target}"
  local f sum
  for f in "$@"; do
    # A separate assignment, so a failed hash stops the script.
    sum=$(sha1sum < "$f" | cut -c1-40)
    [[ ${#sum} -eq 40 ]] || { echo "${f}: no SHA-1" >&2; return 1; }
    cp -- "$f" "fuzz/corpus/${target}/${sum}"
  done
  echo "${target}: $(find "fuzz/corpus/${target}" -type f | wc -l) inputs"
}
# Sets `files` to the NUL-separated paths `find "$@"` prints. Reads a
# file, not a process substitution, so a find error stops the script.
find_files() {
  local list="${scratch}/files"
  find "$@" > "${list}"
  files=()
  while IFS= read -r -d '' f; do files+=("$f"); done < "${list}"
}
# Fixture groups are optional sources: a group with no file of this
# kind is fine. The formats/ globs below are required, and `cp` fails
# on an unmatched one.
group_files() {
  find_files fixtures/benign fixtures/suspicious -mindepth 2 -maxdepth 2 -type f -name "$1" -print0
}
# The multi-block vectors exceed bzip2's -max_len; these fit it.
small="${scratch}/bzip2"
mkdir "${small}"
python3 -I fuzz/seeds/gen_bzip2_small.py "${small}"
seed bzip2 fixtures/formats/bzip2/*.in "${small}"/*.in
# The inflate target tries raw deflate, zlib and gzip on each input.
seed inflate fixtures/formats/inflate/*.in fixtures/formats/gzip/*.in
cpio="${scratch}/cpio"
mkdir "${cpio}"
python3 -I fuzz/seeds/gen_cpio_structural.py "${cpio}"
seed parse_cpio fixtures/formats/cpio/*.cpio "${cpio}"/*.cpio
group_files '*.pkg'
seed parse_xar fixtures/formats/xar/*.xar fixtures/formats/xar/*.pkg ${files[@]+"${files[@]}"}
group_files '*.zip'
seed parse_zip fixtures/formats/zip/*.zip ${files[@]+"${files[@]}"}
group_files '*.png'
seed parse_png fixtures/formats/png/*.png ${files[@]+"${files[@]}"}
find_files fixtures -path fixtures/formats -prune -o -name '*.plist' -print0
seed parse_plist ${files[@]+"${files[@]}"}
# Mutation won't reach the amplification shapes; a separate call keeps the
# fixture set's own missing-source check.
plist="${scratch}/plist"
mkdir "${plist}"
python3 -I fuzz/seeds/gen_plist_amplification.py "${plist}"
seed parse_plist "${plist}"/*.plist
seed parse_der_entitlements fixtures/formats/der_entitlements/*.der
# Mach-O by magic (thin 32/64-bit either endian, fat 32/64), not by
# name. Java .class shares cafebabe; its bytes 4-7 are a version
# (>= 45) where a fat header has a small arch count.
machos=()
find_files fixtures -path fixtures/formats -prune -o -type f -print0
for f in ${files[@]+"${files[@]}"}; do
  head8=$(od -An -tx1 -N8 "$f" | tr -d ' \n')
  case "${head8:0:8}" in
    feedface|cefaedfe|feedfacf|cffaedfe) machos+=("$f") ;;
    cafebabe|cafebabf)
      if [[ ${#head8} -eq 16 ]] && (( 16#${head8:8:8} < 45 )); then
        machos+=("$f")
      fi
      ;;
  esac
done
seed parse_macho ${machos[@]+"${machos[@]}"}
