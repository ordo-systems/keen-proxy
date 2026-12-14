#!/usr/bin/env python3
"""List exact package release assets, or stage a validated flat builder output."""

import re
import shutil
import sys
from pathlib import Path


KEYS = {"keenproxy.pub", "keenproxy.pem"}
INDEX = {"Packages.gz", "Packages.sig", "Packages.rsa"}


def feed_names(tag, table):
    if not re.fullmatch(r"v(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", tag):
        raise ValueError(f"Not a stable tag: {tag}")
    version = tag[1:]
    names = set(INDEX)
    arches = set()
    ipk = apk = False
    for row in table.read_text().splitlines():
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        fields = row.split()
        if len(fields) != 3:
            raise ValueError(f"Invalid package architecture row: {row}")
        suffix, arch, platform = fields
        if (suffix not in {"amd64", "386", "armv5", "arm64", "mipsle", "mipsbe"}
                or not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", arch)
                or arch in arches
                or platform not in {"entware", "openwrt", "openwrt24", "openwrt25"}):
            raise ValueError(f"Invalid or duplicate package architecture row: {row}")
        arches.add(arch)
        if platform in {"entware", "openwrt", "openwrt24"}:
            ipk = True
            names.update({f"keenproxy_{version}-1_{arch}.ipk", f"keenproxy-lite_{version}-1_{arch}.ipk"})
        if platform in {"openwrt", "openwrt25"}:
            apk = True
            names.update({f"packages-{arch}.adb", f"keenproxy-{version}-r1-{arch}.apk",
                          f"keenproxy-lite-{version}-r1-{arch}.apk"})
    if not (ipk and apk):
        raise ValueError("Both IPK and APK package architectures are required")
    return names


def check_directory(path, names):
    if path.is_symlink() or {entry.name for entry in path.iterdir()} != names:
        raise ValueError(f"Unexpected or missing package outputs in {path}")


def check_assets(output, names):
    check_directory(output, {"feed", "keys"})
    check_directory(output / "feed", names)
    check_directory(output / "keys", KEYS)
    assets = [output / "feed" / name for name in sorted(names)]
    assets.extend(output / "keys" / name for name in sorted(KEYS))
    for path in assets:
        if path.is_symlink() or not path.is_file() or not 0 < path.stat().st_size < 2 * 1024**3:
            raise ValueError(f"Package asset must be a non-empty regular file smaller than 2 GiB: {path.name}")
    return assets


def stage(assets, dist):
    for path in assets:
        if (dist / path.name).exists() or (dist / path.name).is_symlink():
            raise ValueError(f"Package asset would replace an existing release file: {path.name}")
    for path in assets:
        shutil.move(path, dist / path.name)


def main(args):
    tag, table, *staging = args
    names = feed_names(tag, Path(table))
    if staging:
        output, *dist = map(Path, staging)
        assets = check_assets(output, names)
        if dist:
            stage(assets, dist[0])
    print("\n".join(sorted(names | KEYS | {"package-install.sh"})))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError) as error:
        sys.exit(str(error))
