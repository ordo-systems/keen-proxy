#!/usr/bin/env bash
# Publish exactly the retained payload to the release ID resolved before the build.
set -euo pipefail

workflow_root=$PWD
cd "$1"
mode=${2:-}
release_packages=${RELEASE_PACKAGES:-false}
[[ "$RELEASE_ID" =~ ^[0-9]+$ ]]
[[ "$RELEASE_TAG" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?$ ]]
[[ "$RELEASE_REVISION" =~ ^[0-9a-f]{40}$ ]]
[[ "$RELEASE_NATIVE" == true || "$RELEASE_NATIVE" == false ]]
[[ "$RELEASE_ENTWARE_CONTROLLER" == true || "$RELEASE_ENTWARE_CONTROLLER" == false ]]
[[ "$RELEASE_BOOTSTRAP" == true || "$RELEASE_BOOTSTRAP" == false ]]
[[ "$RELEASE_SBOM" == true || "$RELEASE_SBOM" == false ]]
[[ "$RELEASE_RECOVERY" == true || "$RELEASE_RECOVERY" == false ]]
[[ "$release_packages" == true || "$release_packages" == false ]]
endpoint="repos/$GH_REPO/releases/$RELEASE_ID"

fail() { echo "Release $RELEASE_TAG: $*" >&2; exit 1; }

[[ "$RELEASE_RECOVERY" == true || "$RELEASE_NATIVE" == true ]] ||
    fail 'draft releases require keenproxy.openwrt'

check_identity() {
    local release revision
    release=$(gh api "$endpoint")
    jq -e --arg tag "$RELEASE_TAG" --arg sha "$RELEASE_REVISION" \
        --argjson recovery "$RELEASE_RECOVERY" '
        .tag_name == $tag and .draft == ($recovery | not) and
        ($recovery or (.target_commitish == $sha and (.prerelease | not)))' \
        <<< "$release" >/dev/null || fail 'release identity or publication state changed'
    revision=$(gh api "repos/$GH_REPO/commits/refs/tags/$RELEASE_TAG" --jq .sha)
    [[ "$revision" == "$RELEASE_REVISION" ]] || fail 'tag no longer points to the built commit'
}

assets=(keenproxy-source.tar.gz keenproxy-notices.tar.gz install.sh BUILD_INFO.txt)
if [[ "$RELEASE_BOOTSTRAP" == true ]]; then assets+=(bootstrap.sh); fi
if [[ "$RELEASE_ENTWARE_CONTROLLER" == true ]]; then assets+=(S99keenproxy); fi
if [[ "$RELEASE_SBOM" == true ]]; then assets+=(keenproxy.spdx.json); fi
read -ra architectures <<< "$RELEASE_ARCHITECTURES"
for arch in "${architectures[@]}"; do
    [[ "$arch" =~ ^(amd64|386|armv5|arm64|mipsle|mipsbe)$ ]]
    assets+=("keenproxy-linux-$arch" "keenproxy-lite-linux-$arch")
done
if [[ "$RELEASE_NATIVE" == true ]]; then assets+=(keenproxy.openwrt); fi

if [[ "$release_packages" == true ]]; then
    names=$(python3 -I "$workflow_root/packaging-ci/package-assets.py" \
        "$RELEASE_TAG" "$workflow_root/packaging/architectures.txt")
    mapfile -t package_assets <<< "$names"
    assets+=("${package_assets[@]}")
fi

list_release_metadata() {
    gh api --paginate --slurp "$1?per_page=100" |
        jq -ce 'if type == "array" and all(.[]; type == "array") then add
            else error("invalid release metadata pages") end'
}

# Older drafts may go public without changing Latest. Only replacements for
# Latest must preserve the feed served at its stable download URLs.
select_make_latest() {
    local stable newest current entries has_feed
    stable=$(list_release_metadata "repos/$GH_REPO/releases" |
        jq -ce '
            if all(.[]; type == "object" and (.draft | type == "boolean") and
                (.prerelease | type == "boolean") and (.tag_name | type == "string")) then
                map(select(.draft == false and .prerelease == false) | .tag_name)
            else error("invalid published release metadata") end') ||
        fail 'cannot inspect published releases'
    newest=$(jq -r '.[] | select(test("^v[0-9]+\\.[0-9]+\\.[0-9]+$"))' <<< "$stable" |
        { cat; printf '%s\n' "$RELEASE_TAG"; } | LC_ALL=C sort -V | tail -n 1) ||
        fail 'cannot determine the newest stable release'
    if [[ "$newest" != "$RELEASE_TAG" ]]; then
        echo false
        return
    fi
    # An empty stable list proves this is the first stable release. Otherwise
    # an error looking up GitHub Latest is not evidence that there is no feed.
    if [[ "$release_packages" == false && "$stable" != '[]' ]]; then
        current=$(gh api "repos/$GH_REPO/releases/latest" | jq -er .id) ||
            fail 'cannot inspect GitHub Latest release'
        [[ "$current" =~ ^[0-9]+$ ]] || fail 'cannot inspect GitHub Latest release ID'
        entries=$(list_release_metadata "repos/$GH_REPO/releases/$current/assets") ||
            fail 'cannot inspect GitHub Latest assets'
        has_feed=$(jq -r 'any(.[]; .name | test("^(Packages\\.(gz|sig|rsa)|packages-.+\\.adb)$"))' <<< "$entries") ||
            fail 'cannot inspect GitHub Latest assets'
        [[ "$has_feed" == false ]] ||
            fail 'GitHub Latest has package feed assets; this release requires a complete signed package payload'
    fi
    echo true
}

asset_entry() {
    jq -c --arg name "$1" '
        [.[] | select(.name == $name)]
        | if length == 1 then .[0] elif length == 0 then empty else error("duplicate asset") end
    ' <<< "$remote"
}

verify_asset() {
    local name=$1 entry=$2 expected digest id
    jq -e '.state == "uploaded"' <<< "$entry" >/dev/null || fail "$name did not finish uploading"
    if [[ "$name" == SHA256SUMS ]]; then
        expected=$(sha256sum SHA256SUMS)
        expected=${expected%% *}
    else
        expected=$(awk -v name="$name" '$2 == name {print $1; exit}' SHA256SUMS)
    fi
    digest=$(jq -r '.digest // empty' <<< "$entry")
    if [[ -n "$digest" ]]; then
        [[ "$digest" == "sha256:$expected" ]] || fail "$name differs from the retained payload"
    else
        # Older assets may not have a server-side digest.
        id=$(jq -er .id <<< "$entry")
        digest=$(gh api -H 'Accept: application/octet-stream' "repos/$GH_REPO/releases/assets/$id" | sha256sum)
        [[ "${digest%% *}" == "$expected" ]] || fail "$name differs from the retained payload"
    fi
}

download_asset() {
    local name=$1 target=$2 entry id
    entry=$(asset_entry "$name")
    [[ -n "$entry" ]] || fail "$name is missing from the published release"
    id=$(jq -er 'select(.state == "uploaded").id' <<< "$entry")
    gh api -H 'Accept: application/octet-stream' "repos/$GH_REPO/releases/assets/$id" > "$target"
}

if [[ "$mode" == --restore-package-assets ]]; then
    # The current opt-in cannot change an already published release's layout.
    [[ "$RELEASE_RECOVERY" == true && "$release_packages" == false ]]
    check_identity
    remote=$(list_release_metadata "$endpoint/assets")
    manifest=$(mktemp)
    trap 'rm -f "$manifest"' EXIT
    download_asset SHA256SUMS "$manifest"
    if awk '$2 ~ /^(package-install\.sh|keenproxy\.(pub|pem)|Packages\.(gz|sig|rsa))$/ ||
            $2 ~ /\.(ipk|apk|adb)$/ {found=1} END {exit !found}' "$manifest"; then
        cmp -s SHA256SUMS <(head -n "${#assets[@]}" "$manifest") ||
            fail 'published manifest does not match the rebuilt base assets'
        for key in keenproxy.pub keenproxy.pem; do
            download_asset "$key" "$key"
        done
        awk '$2 == "keenproxy.pub" || $2 == "keenproxy.pem"' "$manifest" |
            sha256sum --check --strict
        cp "$manifest" SHA256SUMS
        echo 'enabled=true' >> "$GITHUB_OUTPUT"
    else
        echo 'enabled=false' >> "$GITHUB_OUTPUT"
    fi
    exit 0
fi

[[ "$(awk '{ print $2 }' SHA256SUMS | LC_ALL=C sort)" == "$(printf '%s\n' "${assets[@]}" | LC_ALL=C sort)" ]] ||
    fail 'checksum manifest does not list exactly the expected files'
if [[ "$RELEASE_RECOVERY" == true && "$release_packages" == true ]]; then
    # Do not download the whole feed: publication below verifies every remote digest.
    for name in "${assets[@]}"; do
        case "$name" in Packages.*|*.ipk|*.apk|*.adb) continue ;; esac
        [[ -f "$name" ]] || fail "$name is missing from the retained payload"
    done
    sha256sum --check --strict --ignore-missing SHA256SUMS
else
    sha256sum --check --strict SHA256SUMS
fi
[[ "$(head -n 2 BUILD_INFO.txt)" == "$(printf 'Version: %s\nCommit: %s' "$RELEASE_TAG" "$RELEASE_REVISION")" ]] ||
    fail 'build identity does not match the release'
assets+=(SHA256SUMS)
# Local payload checks only; used before attesting, without any GitHub calls.
if [[ "$mode" == --preflight ]]; then exit 0; fi

check_identity
if [[ "$RELEASE_RECOVERY" == false && "$release_packages" == false ]]; then
    # Reject a skipped package build before uploading a base-only manifest,
    # so a retry can still publish the signed payload to this draft.
    select_make_latest >/dev/null
fi
remote=$(list_release_metadata "$endpoint/assets")
if [[ "$RELEASE_RECOVERY" == false ]]; then
    jq -e --arg allowed "$(printf '%s\n' "${assets[@]}")" '
        ($allowed | split("\n")) as $expected |
        all(.[]; .name as $name | $expected | index($name) != null)
    ' <<< "$remote" >/dev/null || fail 'draft contains unexpected assets'
fi
missing=()
for name in "${assets[@]}"; do
    entry=$(asset_entry "$name")
    if [[ -z "$entry" ]]; then
        missing+=("$name")
    elif [[ "$RELEASE_RECOVERY" == false ]] && jq -e '.state == "starter"' <<< "$entry" >/dev/null; then
        # Recover abandoned uploads in the draft, never touch published assets.
        id=$(jq -er .id <<< "$entry")
        gh api --method DELETE "repos/$GH_REPO/releases/assets/$id"
        missing+=("$name")
    else
        verify_asset "$name" "$entry"
    fi
done
if [[ "$RELEASE_RECOVERY" == true && "$release_packages" == true ]]; then
    # A published package feed is immutable, including on an explicit repair.
    [[ ${#missing[@]} -eq 0 ]] || fail "published package release is missing assets: ${missing[*]}"
    [[ "$(jq length <<< "$remote")" == "${#assets[@]}" ]] || fail 'published package release contains unexpected assets'
    check_identity
    exit 0
fi
for name in "${missing[@]}"; do
    curl --fail-with-body --silent --show-error --connect-timeout 20 --max-time 180 \
        -H "Authorization: Bearer $GH_TOKEN" -H 'Content-Type: application/octet-stream' \
        --data-binary "@$name" "https://uploads.github.com/$endpoint/assets?name=$name" >/dev/null
done

remote=$(list_release_metadata "$endpoint/assets")
for name in "${assets[@]}"; do
    entry=$(asset_entry "$name")
    [[ -n "$entry" ]] || fail "$name is missing after upload"
    verify_asset "$name" "$entry"
done
if [[ "$RELEASE_RECOVERY" == false ]]; then
    [[ "$(jq length <<< "$remote")" == "${#assets[@]}" ]] || fail 'draft contains unexpected assets'
    # Read the pinned files from the tag, but never run tools from it.
    (
        cd "$workflow_root/release-source"
        [[ "$(git rev-parse HEAD)" == "$RELEASE_REVISION" ]] ||
            fail 'promotion preflight checkout does not match the built commit'
        python3 -I "$workflow_root/tools/update-presets.py" --check
    )
fi
check_identity
if [[ "$RELEASE_RECOVERY" == false ]]; then
    latest=$(select_make_latest)
    gh api --method PATCH "$endpoint" -F draft=false -f "make_latest=$latest" \
        --jq '.html_url'
fi
