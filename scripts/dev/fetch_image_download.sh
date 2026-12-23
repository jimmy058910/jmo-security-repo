#!/bin/sh
# Download one GitHub release file for the image and compare it with its pinned sha256.
#
#   sh fetch_image_download.sh <url> <output file>
#
# image_downloads.sha256, beside this script, has one `<sha256>  <url>` line for
# each file the Dockerfile's download steps download from a GitHub release. The URL
# is compared whole, and one without a line of its own is not downloaded. On a
# failure after the two arguments are read, the script prints one line that names the
# URL, removes the output file and exits 1. When curl, or another program it runs,
# fails, that program's own message comes first.
set -eu

table_name="scripts/dev/image_downloads.sha256"

if [ $# -ne 2 ]; then
  printf '%s\n' "usage: fetch_image_download.sh <url> <output file>" >&2
  exit 1
fi
url=$1
output=$2

fail() {
  trap '' PIPE # standard error may be closed, or a pipe that nobody reads
  printf '%s\n' "$1" >&2 || :
  rm -f -- "$output"
  exit 1
}

malformed="the line for $url in $table_name is not \`<64 lower-case hex digits>  <url>\`"
# awk judges the value, because the shell drops a NUL byte from what it reads.
# shellcheck disable=SC2016 # the $ are awk's
pinned=$(URL=$url awk '
  $2 == ENVIRON["URL"] {
    lines++
    value = $1
    good = NF == 2 && length($1) == 64 && $1 !~ /[^0123456789abcdef]/
  }
  END {
    if (lines == 0) exit 3
    if (lines > 1) exit 4
    if (!good) exit 5
    print value
  }
' "$(dirname "$0")/image_downloads.sha256") || case $? in
3) fail "no sha256 for $url in $table_name: update_versions.py --sync writes a line for each URL of the Dockerfile's download steps" ;;
4) fail "more than one line for $url in $table_name" ;;
5) fail "$malformed" ;;
*) fail "could not read $table_name for $url" ;;
esac
case $pinned in
*[!0123456789abcdef]*) fail "$malformed" ;;
esac
[ ${#pinned} -eq 64 ] || fail "$malformed"

curl -fsSL --retry 3 --retry-delay 5 --retry-all-errors --connect-timeout 30 --max-time 600 "$url" -o "$output" ||
  fail "could not download $url: curl exited with $?"

actual=$(sha256sum <"$output") || fail "could not read the download of $url"
actual=${actual%% *}
[ "$actual" = "$pinned" ] ||
  fail "sha256 mismatch for $url: pinned $pinned, the download is $actual"
