#!/usr/bin/env bash
# Syncs packaging/arch/{mahoro,mahoro-bin}/{PKGBUILD,.SRCINFO} to release tag
# <tag> (default: v<workspace.package.version> in Cargo.toml). The tag and its
# GitHub Release assets must already be published.
#
# A packaging-only change keeps the tag: raise pkgrel by hand, then run this
# to verify unchanged checksums and refresh .SRCINFO.
#
# To publish, copy PKGBUILD and .SRCINFO from each directory into clones of
#   ssh://aur@aur.archlinux.org/mahoro.git
#   ssh://aur@aur.archlinux.org/mahoro-bin.git
# commit, and push there.
#
# usage: scripts/aur.sh [<tag>]
# needs: curl, sha256sum, makepkg, python3 (Arch Linux)
set -euo pipefail

cd "$(dirname "$0")/.."

die() {
    echo "aur: $*" >&2
    exit 1
}

for tool in curl sha256sum makepkg python3; do
    command -v "$tool" >/dev/null || die "$tool is needed"
done

if [ $# -gt 1 ]; then
    die "usage: $0 [<tag>]"
fi
if [ $# -eq 1 ] && [ -n "$1" ]; then
    tag=$1
else
    version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
    tag=v$version
fi
version=${tag#v}
pkgver=${version//-/}

src_pkg=packaging/arch/mahoro/PKGBUILD
bin_pkg=packaging/arch/mahoro-bin/PKGBUILD
url=$(sed -n "s/^url='\(.*\)'\$/\1/p" "$src_pkg")
[ -n "$url" ] || die "no url= in $src_pkg"

retry_fetch() {
    local dest=$1 from=$2 try
    for try in 1 2 3 4 5; do
        curl --fail --location --silent --show-error -o "$dest" "$from" && return
        [ "$try" = 5 ] && die "cannot fetch $from (is $tag published?)"
        sleep 10
    done
}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

src_archive=$url/archive/refs/tags/$tag.tar.gz
echo "aur: fetching $src_archive"
retry_fetch "$work/source.tar.gz" "$src_archive"
src_sum=$(sha256sum "$work/source.tar.gz" | cut -d' ' -f1)

sums_url=$url/releases/download/$tag/SHA256SUMS.txt
echo "aur: fetching $sums_url"
retry_fetch "$work/SHA256SUMS.txt" "$sums_url"
sum_of() {
    local asset=$1 sum
    sum=$(awk -v f="$asset" '$2 == f { print $1 }' "$work/SHA256SUMS.txt")
    [ -n "$sum" ] || die "$asset not found in SHA256SUMS.txt for $tag"
    printf '%s\n' "$sum"
}
amd64_sum=$(sum_of "mahoro-linux-amd64-$tag.tar.gz")
arm64_sum=$(sum_of "mahoro-linux-arm64-$tag.tar.gz")

update_source_pkg() {
    local old_tag old_sum
    old_tag=$(sed -n 's/^_tag=//p' "$src_pkg")
    old_sum=$(sed -n "s/^sha256sums=('\(.*\)')\$/\1/p" "$src_pkg")
    if [ "$old_tag" = "$tag" ]; then
        [ "$old_sum" = "$src_sum" ] || die "source archive of $tag changed: $old_sum is now $src_sum"
    else
        sed -i -e "s/^_tag=.*/_tag=$tag/" -e "s/^pkgver=.*/pkgver=$pkgver/" \
            -e 's/^pkgrel=.*/pkgrel=1/' -e "s/^sha256sums=.*/sha256sums=('$src_sum')/" "$src_pkg"
    fi
}

update_bin_pkg() {
    local old_tag old_amd64 old_arm64
    old_tag=$(sed -n 's/^_tag=//p' "$bin_pkg")
    old_amd64=$(sed -n "s/^sha256sums_x86_64=('\(.*\)')\$/\1/p" "$bin_pkg")
    old_arm64=$(sed -n "s/^sha256sums_aarch64=('\(.*\)')\$/\1/p" "$bin_pkg")
    if [ "$old_tag" = "$tag" ]; then
        [ "$old_amd64" = "$amd64_sum" ] || die "amd64 asset of $tag changed: $old_amd64 is now $amd64_sum"
        [ "$old_arm64" = "$arm64_sum" ] || die "arm64 asset of $tag changed: $old_arm64 is now $arm64_sum"
    else
        sed -i -e "s/^_tag=.*/_tag=$tag/" -e "s/^pkgver=.*/pkgver=$pkgver/" \
            -e 's/^pkgrel=.*/pkgrel=1/' \
            -e "s/^sha256sums_x86_64=.*/sha256sums_x86_64=('$amd64_sum')/" \
            -e "s/^sha256sums_aarch64=.*/sha256sums_aarch64=('$arm64_sum')/" "$bin_pkg"
    fi
}

update_source_pkg
update_bin_pkg

(cd packaging/arch/mahoro && makepkg --printsrcinfo >.SRCINFO)
(cd packaging/arch/mahoro-bin && makepkg --printsrcinfo >.SRCINFO)
echo "aur: synced mahoro and mahoro-bin to $pkgver (tag $tag)"
