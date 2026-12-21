#!/usr/bin/env python3
"""Verify signed package feed integrity and compute its binding digest.

The verification step runs in the trusted packaging job after signing with the
installed usign, OpenSSL, and apk-tools, without secrets. The publish preflight
uses the digest command to bind the downloaded bytes to that verified result.
Tests use synthetic fixtures and stub tool wrappers; no override exists.
"""

import gzip
import hashlib
import importlib.util
import json
import re
import ssl
from pathlib import Path
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

sys.dont_write_bytecode = True

DEFAULT_PUBLIC_BASE_URL = "https://github.com/ordo-systems/keen-proxy/releases/latest/download"
PUBLIC_TIMEOUT_SECONDS = 30
PUBLIC_MAX_REDIRECTS = 10
PUBLIC_SAFE_HEADERS = {"User-Agent": "keenproxy-release-check/1", "Accept": "*/*"}


def load_asset_helper():
    path = Path(__file__).resolve().parent / "package-assets.py"
    spec = importlib.util.spec_from_file_location("package_assets", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_rows(table):
    rows = []
    for line in Path(table).read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 3:
            raise ValueError(f"Invalid package architecture row: {line}")
        rows.append(tuple(fields))
    return rows


def expected_package_maps(helper, tag, table, names):
    version = tag[1:]
    ipk_version = f"{version}-1"
    apk_version = f"{version}-r1"
    ipks = {}
    apks = {}
    for _suffix, arch, platform in read_rows(table):
        if platform in {"entware", "openwrt", "openwrt24"}:
            for package in ("keenproxy", "keenproxy-lite"):
                filename = f"{package}_{ipk_version}_{arch}.ipk"
                ipks[filename] = (package, ipk_version, arch)
        if platform in {"openwrt", "openwrt25"}:
            arch_apks = apks.setdefault(arch, {})
            for package in ("keenproxy", "keenproxy-lite"):
                filename = f"{package}-{apk_version}-{arch}.apk"
                arch_apks[filename] = (package, apk_version, arch)
    expected = set(helper.INDEX) | set(ipks)
    for arch, arch_apks in apks.items():
        expected.add(f"packages-{arch}.adb")
        expected.update(arch_apks)
    if expected != names:
        raise ValueError("Architecture table does not match package asset names")
    return ipks, apks


def run_command(command, cwd):
    try:
        result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    except OSError as error:
        raise ValueError(f"Cannot run {command[0]}: {error}") from error
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        if detail:
            detail = f": {detail}"
        raise ValueError(f"{' '.join(command)} failed with exit {result.returncode}{detail}")
    return result.stdout


def verify_ipk_index(feed, keys, ipks):
    compressed = feed / "Packages.gz"
    try:
        index = gzip.decompress(compressed.read_bytes())
    except (OSError, EOFError) as error:
        raise ValueError(f"Invalid Packages.gz: {error}") from error
    with tempfile.TemporaryDirectory(prefix="keenproxy-packages-index-") as tmp:
        index_path = Path(tmp) / "Packages"
        index_path.write_bytes(index)
        run_command([
            "usign", "-V", "-p", str(keys / "keenproxy.pub"),
            "-m", str(index_path), "-x", str(feed / "Packages.sig"),
        ], feed)
        run_command([
            "openssl", "dgst", "-sha256", "-verify", str(keys / "keenproxy.pem"),
            "-signature", str(feed / "Packages.rsa"), str(index_path),
        ], feed)

    try:
        index_text = index.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"Invalid package index text: {error}") from error
    records = []
    current = {}
    for line in index_text.splitlines():
        if not line.strip():
            if current:
                records.append(current)
                current = {}
            continue
        if ":" not in line or line[0] in " \t":
            raise ValueError("Malformed package index line")
        field, value = line.split(":", 1)
        field = field.strip()
        if not field or field in current:
            raise ValueError(f"Invalid or duplicate package index field: {field}")
        current[field] = value.strip()
    if current:
        records.append(current)

    seen = set()
    for record in records:
        filename = record.get("Filename", "")
        if not filename or Path(filename).name != filename or filename in {".", ".."}:
            raise ValueError(f"Invalid package index filename: {filename!r}")
        if filename not in ipks:
            raise ValueError(f"Unexpected package index record: {filename}")
        if filename in seen:
            raise ValueError(f"Duplicate package index record: {filename}")
        package, version, arch = ipks[filename]
        for field, expected in (("Package", package), ("Version", version),
                                ("Architecture", arch)):
            if record.get(field) != expected:
                raise ValueError(
                    f"Package index {filename} has {field} {record.get(field)!r}, expected {expected!r}")
        digest = record.get("SHA256sum", "")
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid package index SHA256sum for {filename}")
        expected_size = record.get("Size", "")
        if not expected_size.isdigit():
            raise ValueError(f"Invalid package index Size for {filename}")
        path = feed / filename
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"IPK is not a regular file: {filename}")
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"IPK SHA-256 does not match the signed index: {filename}")
        if str(path.stat().st_size) != expected_size:
            raise ValueError(f"IPK size does not match the signed index: {filename}")
        seen.add(filename)
    missing = sorted(set(ipks) - seen)
    if missing:
        raise ValueError(f"Signed index is missing IPK records: {', '.join(missing)}")


def normalize_apk_index(document):
    packages = sorted(
        document["packages"],
        key=lambda entry: (entry.get("name", ""), entry.get("version", ""), entry.get("arch", "")),
    )
    return {"pkgname-spec": document.get("pkgname-spec"), "packages": packages}


def verify_apk_index(feed, keys, arch, arch_apks):
    expected = set(arch_apks.values())
    index = feed / f"packages-{arch}.adb"
    for path in [index] + [feed / filename for filename in sorted(arch_apks)]:
        run_command(["apk", "--keys-dir", str(keys), "verify", str(path)], feed)
    # The signature checks above establish trust; adbdump only extracts metadata.
    dump = run_command([
        "apk", "--keys-dir", str(keys), "adbdump", "--format", "json", str(index),
    ], feed)
    try:
        document = json.loads(dump)
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid APK index dump for {index.name}: {error}") from error
    if not isinstance(document, dict) or not isinstance(document.get("packages"), list):
        raise ValueError(f"Invalid APK index structure: {index.name}")
    if document.get("pkgname-spec") != "${name}-${version}-${arch}.apk":
        raise ValueError(f"APK index has an unexpected package name specification: {index.name}")
    seen = set()
    for entry in document["packages"]:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid APK index package entry: {index.name}")
        key = (entry.get("name"), entry.get("version"), entry.get("arch"))
        if key not in expected:
            raise ValueError(f"APK index has an unexpected package entry: {key!r}")
        if key in seen:
            raise ValueError(f"APK index has a duplicate package entry: {key!r}")
        seen.add(key)
    missing = expected - seen
    if missing:
        raise ValueError(f"APK index is missing package entries: {sorted(missing)!r}")
    # Bind the signed index entries to the verified payload bytes using the
    # native index builder: mkndx derives package identity, hashes, and sizes
    # from the exact verified APK files, so an independently signed payload
    # with the same version but different bytes cannot match the signed index.
    with tempfile.TemporaryDirectory(prefix=f"keenproxy-apk-index-{arch}-") as tmp:
        regenerated = Path(tmp) / index.name
        run_command([
            "apk", "--keys-dir", str(keys), "mkndx",
            "--pkgname-spec", "${name}-${version}-${arch}.apk",
            "--output", str(regenerated),
            *[str(feed / filename) for filename in sorted(arch_apks)],
        ], feed)
        regenerated_dump = run_command([
            "apk", "--keys-dir", str(keys), "adbdump", "--format", "json", str(regenerated),
        ], feed)
    try:
        expected_document = json.loads(regenerated_dump)
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid regenerated APK index dump for {index.name}: {error}") from error
    if not isinstance(expected_document, dict) or not isinstance(expected_document.get("packages"), list):
        raise ValueError(f"Invalid regenerated APK index structure: {index.name}")
    if normalize_apk_index(document) != normalize_apk_index(expected_document):
        raise ValueError(f"Signed APK index does not match verified APK payload metadata: {index.name}")


def digest_lines(files):
    lines = []
    for name, path in sorted(files):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}\n")
    return hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()


def package_files(helper, tag, table, root, *, staged):
    names = helper.feed_names(tag, Path(table))
    expected = sorted(names | helper.KEYS)
    root = Path(root).resolve()
    if not staged:
        feed = root / "feed"
        keys = root / "keys"
    files = []
    for name in expected:
        if staged:
            path = root / name
        elif name in names:
            path = feed / name
        else:
            path = keys / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Package file is missing or not regular: {name}")
        files.append((name, path))
    return files


def verify(tag, table, output):
    helper = load_asset_helper()
    names = helper.feed_names(tag, Path(table))
    output = Path(output).resolve()
    helper.check_assets(output, names)
    ipks, apks = expected_package_maps(helper, tag, table, names)
    feed = output / "feed"
    keys = output / "keys"
    verify_ipk_index(feed, keys, ipks)
    for arch, arch_apks in sorted(apks.items()):
        verify_apk_index(feed, keys, arch, arch_apks)
    return digest_lines(package_files(helper, tag, table, output, staged=False))


class PublicCheckError(ValueError):
    """Fail-closed post-publication public Latest verification error."""


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def public_asset_names(tag, table):
    helper = load_asset_helper()
    helper.feed_names(tag, Path(table))
    rows = read_rows(table)
    version = tag[1:]
    names = set(helper.INDEX)
    apk_arches = sorted({arch for _suffix, arch, platform in rows
                         if platform in {"openwrt", "openwrt25"}})
    names.update(f"packages-{arch}.adb" for arch in apk_arches)
    entware_arches = sorted({arch for _suffix, arch, platform in rows if platform == "entware"})
    for arch in entware_arches:
        for package in ("keenproxy", "keenproxy-lite"):
            names.add(f"{package}_{version}-1_{arch}.ipk")
    return sorted(names)


def read_staged_public_hashes(tag, table, staged):
    staged = Path(staged).resolve()
    if staged.is_symlink() or not staged.is_dir():
        raise PublicCheckError(f"Trusted staged directory is missing: {staged}")
    manifest = staged / "SHA256SUMS"
    if manifest.is_symlink() or not manifest.is_file():
        raise PublicCheckError("Trusted staged SHA256SUMS is missing")
    entries = {}
    for line_number, line in enumerate(manifest.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        match = re.fullmatch(r"([0-9a-f]{64})  ([^\s/]+)", line)
        if not match:
            raise PublicCheckError(f"Invalid staged SHA256SUMS line {line_number}")
        digest, name = match.groups()
        if name in entries:
            raise PublicCheckError(f"Duplicate staged SHA256SUMS entry: {name}")
        entries[name] = digest
    hashes = {}
    for name in public_asset_names(tag, table):
        if name not in entries:
            raise PublicCheckError(f"Staged SHA256SUMS is missing public asset: {name}")
        path = staged / name
        if path.is_symlink() or not path.is_file():
            raise PublicCheckError(f"Trusted staged asset is missing or not regular: {name}")
        data = path.read_bytes()
        if not data:
            raise PublicCheckError(f"Trusted staged asset is empty: {name}")
        digest = hashlib.sha256(data).hexdigest()
        if digest != entries[name]:
            raise PublicCheckError(f"Trusted staged asset differs from SHA256SUMS: {name}")
        hashes[name] = (digest, len(data))
    return hashes


def parse_public_https_url(url):
    if not isinstance(url, str) or not url or any(
            ord(char) < 0x20 or ord(char) == 0x7f for char in url):
        raise PublicCheckError("Invalid public URL")
    try:
        parts = urllib.parse.urlsplit(url)
        hostname = parts.hostname
        port = parts.port
    except ValueError:
        raise PublicCheckError("Invalid public URL") from None
    if parts.scheme.lower() != "https":
        raise PublicCheckError("Public URL must use HTTPS")
    if not hostname:
        raise PublicCheckError("Public URL is missing a host")
    if parts.username is not None or parts.password is not None:
        raise PublicCheckError("Public URL must not contain credentials")
    return parts, hostname.lower(), port


def safe_public_url(url):
    _parts, hostname, _port = parse_public_https_url(url)
    return f"https://{hostname}"


def effective_port(port):
    return 443 if port is None else port


def read_bounded_response(response, limit, asset):
    content_length = response.headers.get("Content-Length")
    if content_length is not None:
        try:
            declared = int(content_length)
        except (TypeError, ValueError):
            raise PublicCheckError(f"{asset}: invalid public Content-Length") from None
        if declared < 0:
            raise PublicCheckError(f"{asset}: invalid public Content-Length")
        if declared > limit:
            raise PublicCheckError(f"{asset}: public response exceeds trusted staged size")
    chunks = []
    total = 0
    while total <= limit:
        ceiling = min(65536, limit + 1 - total)
        chunk = response.read(ceiling)
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > limit:
            raise PublicCheckError(f"{asset}: public response exceeds trusted staged size")
    raise PublicCheckError(f"{asset}: public response exceeds trusted staged size")


def public_hop(url, status):
    _parts, hostname, _port = parse_public_https_url(url)
    return {"scheme": "https", "host": hostname, "status": status}


def fetch_public_asset(asset, base_url, tag, context, expected_size, chain):
    base_parts, base_hostname, base_port = parse_public_https_url(base_url.rstrip("/"))
    if base_parts.query or base_parts.fragment:
        raise PublicCheckError("Public base URL must not contain a query or fragment")
    base_path = base_parts.path.rstrip("/")
    suffix = "/releases/latest/download"
    if not base_path.endswith(suffix):
        raise PublicCheckError("Public base URL must end with /releases/latest/download")
    repo_prefix = base_path[:-len(suffix)]
    expected_release_path = f"{repo_prefix}/releases/download/{tag}/{asset}"
    initial = f"https://{base_hostname}{f':{base_port}' if base_port and base_port != 443 else ''}{base_path}/{urllib.parse.quote(asset, safe='')}"
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=context),
        NoRedirectHandler(),
    )
    current = initial
    resolved = False
    for hop in range(PUBLIC_MAX_REDIRECTS + 1):
        parse_public_https_url(current)
        request = urllib.request.Request(current, headers=dict(PUBLIC_SAFE_HEADERS), method="GET")
        try:
            response = opener.open(request, timeout=PUBLIC_TIMEOUT_SECONDS)
        except urllib.error.HTTPError as error:
            code = error.code
            headers = error.headers
            try:
                error.close()
            except Exception:
                pass
            chain.append(public_hop(current, code))
            if code in (301, 302, 303, 307, 308):
                if hop >= PUBLIC_MAX_REDIRECTS:
                    raise PublicCheckError(f"{asset}: too many redirects") from None
                try:
                    location = headers.get("Location") if headers is not None else None
                except Exception:
                    raise PublicCheckError(f"{asset}: invalid redirect") from None
                if not location:
                    raise PublicCheckError(f"{asset}: redirect is missing Location") from None
                try:
                    next_url = urllib.parse.urljoin(current, location)
                except Exception:
                    raise PublicCheckError(f"{asset}: invalid redirect") from None
                try:
                    next_parts, next_host, next_port = parse_public_https_url(next_url)
                except PublicCheckError as error:
                    raise PublicCheckError(f"{asset}: {error}") from None
                except Exception:
                    raise PublicCheckError(f"{asset}: invalid redirect") from None
                decoded_path = urllib.parse.unquote(next_parts.path)
                if decoded_path == expected_release_path:
                    if (next_host, effective_port(next_port)) != (
                            base_hostname, effective_port(base_port)):
                        raise PublicCheckError(
                            f"{asset}: tagged release redirect must stay on canonical origin") from None
                    resolved = True
                elif "/releases/download/" in decoded_path:
                    raise PublicCheckError(
                        f"{asset}: redirect did not resolve expected release {tag}") from None
                current = next_url
                continue
            raise PublicCheckError(f"{asset}: HTTP {code}") from None
        except ssl.SSLError:
            chain.append(public_hop(current, None))
            raise PublicCheckError(f"{asset}: TLS certificate verification failed") from None
        except urllib.error.URLError as error:
            chain.append(public_hop(current, None))
            if isinstance(error.reason, ssl.SSLError):
                raise PublicCheckError(f"{asset}: TLS certificate verification failed") from None
            raise PublicCheckError(f"{asset}: public HTTPS request failed") from None
        except Exception:
            chain.append(public_hop(current, None))
            raise PublicCheckError(f"{asset}: public HTTPS request failed") from None
        status = None
        response_hop_added = False
        try:
            with response:
                status = getattr(response, "status", response.getcode())
                chain.append(public_hop(current, status))
                response_hop_added = True
                if status != 200:
                    raise PublicCheckError(f"{asset}: unexpected HTTP {status}")
                if not resolved:
                    raise PublicCheckError(
                        f"{asset}: redirect chain did not resolve expected release {tag}")
                try:
                    body = read_bounded_response(response, expected_size, asset)
                except PublicCheckError:
                    raise
                except Exception:
                    raise PublicCheckError(f"{asset}: public HTTPS response read failed") from None
        except PublicCheckError:
            raise
        except Exception:
            if not response_hop_added:
                chain.append(public_hop(current, status))
            raise PublicCheckError(f"{asset}: public HTTPS response read failed") from None
        return body
    raise PublicCheckError(f"{asset}: too many redirects")


def verify_public_latest(tag, table, staged, emit=None):
    if emit is None:
        def emit(record):
            print(json.dumps(record, sort_keys=True, separators=(",", ":")), flush=True)
    try:
        hashes = read_staged_public_hashes(tag, table, staged)
        context = ssl.create_default_context()
        evidence = {"release": tag, "base_url": safe_public_url(DEFAULT_PUBLIC_BASE_URL), "assets": []}
        for name, (expected, expected_size) in sorted(hashes.items()):
            chain = []
            try:
                body = fetch_public_asset(
                    name, DEFAULT_PUBLIC_BASE_URL, tag, context, expected_size, chain)
            except PublicCheckError as error:
                emit({
                    "release": tag,
                    "asset": name,
                    "result": "failed",
                    "expected_sha256": expected,
                    "error": str(error),
                    "chain": chain,
                })
                raise
            actual = hashlib.sha256(body).hexdigest()
            if actual != expected:
                message = f"{name}: SHA-256 mismatch (expected {expected}, got {actual})"
                emit({
                    "release": tag,
                    "asset": name,
                    "result": "failed",
                    "sha256": actual,
                    "expected_sha256": expected,
                    "error": message,
                    "chain": chain,
                })
                raise PublicCheckError(message)
            record = {
                "release": tag,
                "asset": name,
                "result": "ok",
                "sha256": actual,
                "chain": chain,
            }
            emit(record)
            evidence["assets"].append({"name": name, "sha256": actual, "chain": chain})
        return evidence
    except PublicCheckError as error:
        raise PublicCheckError(
            f"Post-publication public Latest check failed for release {tag} "
            "(the release is already public; this check cannot prevent or undo publication; "
            f"block the bootstrap-default switch, preserve evidence, and do not retry or replace assets): {error}"
        ) from None
    except Exception:
        raise PublicCheckError(
            f"Post-publication public Latest check failed for release {tag} "
            "(the release is already public; this check cannot prevent or undo publication; "
            "block the bootstrap-default switch, preserve evidence, and do not retry or replace assets): "
            "unexpected verification failure"
        ) from None


def main(args):
    if len(args) == 4 and args[0] == "verify":
        print(verify(args[1], args[2], args[3]))
        return
    if len(args) == 5 and args[0] == "digest" and args[4] == "--staged":
        helper = load_asset_helper()
        print(digest_lines(package_files(helper, args[1], args[2], args[3], staged=True)))
        return
    if len(args) == 4 and args[0] == "verify-latest":
        verify_public_latest(args[1], args[2], args[3])
        return
    raise ValueError(
        "usage: package-integrity.py verify TAG TABLE OUTPUT_DIR | "
        "digest TAG TABLE STAGED_DIR --staged | "
        "verify-latest TAG TABLE STAGED_DIR")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (OSError, ValueError) as error:
        sys.exit(f"Package integrity: {error}")
