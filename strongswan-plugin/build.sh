#!/bin/sh
# Builds libstrongswan-archway-subnets.so for one strongSwan version.
#
#   strongswan-plugin/build.sh <strongswan source tarball> [output dir, default target/strongswan-plugin]
#
# The tarball must be the exact upstream version of the strongSwan the plugin will run in: strongSwan >= 6.0.2 refuses
# a plugin built for another version. Get it from your distribution, which checks it against its signed index:
#   Debian/Ubuntu: apt-get source --download-only strongswan   (strongswan_<version>.orig.tar.*)
#   Fedora:        dnf download --source strongswan, then rpm2cpio <srpm> | cpio -i '*.tar.*'
#
# Only the headers are extracted; strongSwan's configure and build are never run. config.h is written here with the
# few settings the headers read.
set -eu

tarball=${1:?usage: build.sh <strongswan source tarball> [output dir]}
here=$(cd "$(dirname "$0")" && pwd)
out=${2:-$here/../target/strongswan-plugin}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

top=$(tar -tf "$tarball" | head -n 1 | cut -d/ -f1)
version=${top#strongswan-}
case "$version" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) echo "can't read the strongSwan version from $tarball (top folder: $top)" >&2; exit 1 ;;
esac
case "$version" in
    *[!0-9A-Za-z.]*) echo "unexpected characters in version $version" >&2; exit 1 ;;
esac

tar -xf "$tarball" -C "$work" --wildcards "$top/src/libstrongswan/*.h" "$top/src/libcharon/*.h"

cat > "$work/config.h" <<EOF
#define CONFIG_H_INCLUDED 1
#define VERSION "$version"
#define HAVE_ALLOCA_H 1
#define HAVE_SYS_PARAM_H 1
#define HAVE_CLOSEFROM 1
#define HAVE_SIGWAITINFO 1
EOF

mkdir -p "$out"
${CC:-cc} -std=gnu99 -O2 -g -Wall -Wextra -Wno-unused-parameter -Werror \
    -fPIC -shared -fvisibility=default \
    -include "$work/config.h" \
    -I "$work/$top/src/libstrongswan" -I "$work/$top/src/libcharon" \
    -o "$out/libstrongswan-archway-subnets.so" "$here/archway_subnets_plugin.c"
echo "built $out/libstrongswan-archway-subnets.so for strongSwan $version"
