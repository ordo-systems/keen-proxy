#!/usr/bin/env python3
"""Verify exact public package-key bytes against pinned hashes in tagged source.

The trusted pins are literal assignments in the tagged tools/package-install.sh.
This helper reads them without executing tagged code and fails closed until both
values are independently confirmed 64 lowercase hex SHA-256 digests. Tests use
disposable fixture copies and synthetic hashes; there is no override.
"""

import hashlib
import re
from pathlib import Path
import sys


PIN_NAMES = ("trusted_pub_sha256", "trusted_pem_sha256")
CONFIRMED = re.compile(r"[0-9a-f]{64}\Z")


def read_pins(path):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Tagged package installer is not a regular file: {path}")
    found = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip(" \t")
        if "=" not in line:
            continue
        name, value = line.split("=", 1)
        if name not in PIN_NAMES:
            continue
        if name in found:
            raise ValueError(f"Duplicate {name} assignment in tagged {path}")
        value = value.strip(" \t")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        found[name] = value
    missing = [name for name in PIN_NAMES if name not in found]
    if missing:
        raise ValueError(f"Missing {' and '.join(missing)} in tagged {path}")
    return found


def confirmed(value, name):
    if value == "UNCONFIRMED":
        raise ValueError(
            f"{name} is UNCONFIRMED; release is blocked until an independently confirmed "
            "64 lowercase hex SHA-256 replaces it")
    if not CONFIRMED.fullmatch(value):
        raise ValueError(f"{name} must be 64 lowercase hex digits")
    return value


def key_digest(path, label):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} public key is not a regular file: {path}")
    data = path.read_bytes()
    if not data:
        raise ValueError(f"{label} public key is empty: {path}")
    return hashlib.sha256(data).hexdigest()


def compare_key(kind, expected, path):
    actual = key_digest(path, kind)
    if actual != expected:
        raise ValueError(
            f"{Path(path).name} SHA-256 {actual} does not match tagged trusted_{kind}_sha256 {expected}")


def verify_pub(tagged, path):
    pins = read_pins(tagged)
    compare_key("pub", confirmed(pins["trusted_pub_sha256"], "trusted_pub_sha256"), path)


def verify_keys(tagged, pub, pem):
    pins = read_pins(tagged)
    expected = {
        kind: confirmed(pins[f"trusted_{kind}_sha256"], f"trusted_{kind}_sha256")
        for kind in ("pub", "pem")
    }
    compare_key("pub", expected["pub"], pub)
    compare_key("pem", expected["pem"], pem)


def main(args):
    if len(args) == 2 and args[0] == "confirm-pins":
        pins = read_pins(args[1])
        for name in PIN_NAMES:
            confirmed(pins[name], name)
        return
    if len(args) == 3 and args[0] == "verify-pub":
        verify_pub(args[1], args[2])
        return
    if len(args) == 4 and args[0] == "verify-keys":
        verify_keys(args[1], args[2], args[3])
        return
    raise ValueError(
        "usage: package-keys.py confirm-pins TAGGED | verify-pub TAGGED FILE | "
        "verify-keys TAGGED PUB PEM")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError) as error:
        sys.exit(f"Package release keys: {error}")
