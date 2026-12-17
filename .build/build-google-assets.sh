#!/usr/bin/env bash
# Run git submodule update --init -- assets, then .build/build-google-assets.sh [version].
# Uses Node.js 24, Yarn Classic, curl, sha256sum, GNU patch and zip. The submodule stays clean.
# For offline builds set GOOGLE_LOGO_FILE to a local copy of the official, unmodified Google G.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
pin=092c1f54dfbead46213fc7d389283d8528779fc9
if [[ "$(git rev-parse HEAD:assets)" != "$pin" || "$(git -C assets rev-parse HEAD)" != "$pin" ]]; then
    echo "Expected assets at $pin. Initialize the pinned submodule or review the patch before updating it." >&2
    exit 1
fi
if [[ "$(yarn --version)" != 1.22.22 ]]; then
    echo "Install Yarn Classic 1.22.22 to use the pinned frontend lockfile." >&2
    exit 1
fi

mkdir -p "$root/tmp"
stage=$(mktemp -d "$root/tmp/google-assets.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/assets"
git -C assets archive "$pin" | tar -x -C "$stage/assets"
patch --batch --fuzz=0 --forward -d "$stage/assets" -p1 < .build/google-login.patch

logo="$stage/assets/public/assets/google-g.png"
if [[ -n "${GOOGLE_LOGO_FILE:-}" ]]; then
    cp "$GOOGLE_LOGO_FILE" "$logo"
else
    curl -fsSL --proto '=https' --retry 3 --max-time 60 \
      https://developers.google.com/static/identity/images/g-logo.png -o "$logo"
fi
echo "d1ce9c2af0b10a7333abc99bc706f9a6a199e5b65bf3e3009624f076b8638e6a  $logo" | sha256sum -c -

# Match .build/build-assets.sh, with a frozen lockfile and no dependency lifecycle scripts.
export HUSKY=0 NODE_OPTIONS="--max-old-space-size=8192"
cd "$stage/assets"
yarn install --frozen-lockfile --ignore-scripts --network-timeout 1000000
yarn version --new-version "${1:-4.20.0}" --no-git-tag-version
yarn run build
test -s build/index.html
test -s build/assets/google-g.png
cd "$stage"
zip -q -r - assets/build > assets.zip
mv assets.zip "$root/application/statics/assets.zip"
