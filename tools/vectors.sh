#!/usr/bin/env bash
# Copies formato's shared passkey vectors into the core's test resources
# and records the formato commit they come from in VECTORS_REF beside them.
#
#   tools/vectors.sh <formato checkout>   the file as committed at the checkout's HEAD
#   tools/vectors.sh <commit>             the file downloaded from GitHub at that commit
set -euo pipefail

name=gopass-1.17.6.json
dest="$(cd "$(dirname "$0")/.." && pwd)/Tests/PasaporteCoreTests/Resources"
source=${1:?usage: just vectors <formato checkout or commit>}

tmp=$(mktemp "$dest/.vectors.XXXXXX")
trap 'rm -f "$tmp"' EXIT

if [ -d "$source" ]; then
    ref=$(git -C "$source" rev-parse HEAD)
    # CI downloads the file at VECTORS_REF from GitHub, so the commit must be there.
    if [ -z "$(git -C "$source" branch -r --contains "$ref" 2>/dev/null)" ]; then
        echo "warning: formato $ref is not on a remote branch yet; push it before CI runs" >&2
    fi
    git -C "$source" show "$ref:vectors/$name" >"$tmp"
elif [[ $source =~ ^[0-9a-f]{40}$ ]]; then
    ref=$source
    curl -fsSL "https://raw.githubusercontent.com/elpasaporte/formato/$ref/vectors/$name" -o "$tmp"
else
    echo "$source is neither a formato checkout nor a full commit hash" >&2
    exit 1
fi

mv "$tmp" "$dest/$name"
echo "$ref" >"$dest/VECTORS_REF"
echo "$dest/$name from formato $ref"
