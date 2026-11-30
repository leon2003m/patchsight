#!/bin/sh
set -eu
mkdir -p /repo
for v in 1.0 1.1; do
  d=/tmp/pw-demo_$v
  mkdir -p "$d/DEBIAN" "$d/usr/share/pw-demo"
  cat > "$d/DEBIAN/control" <<CTL
Package: pw-demo
Version: $v
Architecture: all
Maintainer: patchsight lab <lab@localhost>
Section: misc
Priority: optional
Description: patchsight lab demo package
 Dummy package used to exercise apt.upgradable in the patchsight lab.
CTL
  echo "pw-demo $v" > "$d/usr/share/pw-demo/VERSION"
  dpkg-deb --root-owner-group --build "$d" "/repo/pw-demo_${v}_all.deb"
done
cd /repo
apt-ftparchive packages . > Packages
gzip -k Packages
apt-ftparchive -o APT::FTPArchive::Release::Origin=pw-lab \
               -o APT::FTPArchive::Release::Suite=pw-lab \
               -o APT::FTPArchive::Release::Label=pw-lab release . > Release
