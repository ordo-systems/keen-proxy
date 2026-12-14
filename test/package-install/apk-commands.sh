#!/bin/sh
# Run in an isolated Linux environment with apk-tools 3.0.5 and OpenSSL.
set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p root/etc/apk/keys keys repo payload/usr/share/keenproxy-package/keenproxy/usr/bin extracted
printf 'synthetic payload\n' > payload/usr/share/keenproxy-package/keenproxy/usr/bin/keenproxy
openssl genrsa -out private.pem 2048
openssl rsa -in private.pem -pubout -out keys/keenproxy.pem
cp keys/keenproxy.pem root/etc/apk/keys/
arch=aarch64_generic
printf '%s\n' "$arch" > root/etc/apk/arch
apk --root "$work/root" --repositories-file /dev/null add --initdb
file="keenproxy-1.2.4-r1-$arch.apk"
apk mkpkg --sign-key private.pem --info name:keenproxy --info version:1.2.4-r1 \
    --info "arch:$arch" --info description:Fixture --info license:GPL-3.0-only \
    --files payload --output "repo/$file"
apk --keys-dir "$work/keys" mkndx --sign-key private.pem \
    --pkgname-spec '${name}-${version}-${arch}.apk' --output "repo/packages-$arch.adb" "repo/$file"
apk --root "$work/root" --arch "$arch" --keys-dir "$work/keys" --repositories-file /dev/null \
    --no-cache --repository "$work/repo/packages-$arch.adb" fetch --output "$work" \
    --pkgname-spec '${name}-${version}-${arch}.apk' keenproxy
cmp "$file" "repo/$file"
apk --root "$work/root" --keys-dir "$work/keys" verify "$file"
apk --root "$work/root" --keys-dir "$work/keys" extract --destination "$work/extracted" "$file"
cmp payload/usr/share/keenproxy-package/keenproxy/usr/bin/keenproxy \
    extracted/usr/share/keenproxy-package/keenproxy/usr/bin/keenproxy
apk --root "$work/root" add --simulate "$work/$file"
apk --root "$work/root" add "$work/$file"
apk --root "$work/root" list --installed keenproxy
cat root/etc/apk/world
