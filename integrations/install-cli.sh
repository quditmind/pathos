#!/bin/sh
# Installs the Governed Code CLI ("governedcode") from a GitHub release and verifies it
# against the release's sha256 checksums (and, when cosign is installed,
# the keyless signature of the checksum file).
#
#   GOVERNED_CODE_CLI_VERSION   release version, e.g. 3.1.0 (required)
#   GOVERNED_CODE_CLI_REPO      GitHub repository of the release (default quditmind/pathos)
#   GOVERNED_CODE_CLI_DIR       install directory (default ./.governedcode-cli)
#
# Prints the path of the installed binary on the last line.
set -eu

version="${GOVERNED_CODE_CLI_VERSION:?set GOVERNED_CODE_CLI_VERSION, e.g. 3.1.0}"
version="${version#v}"
repo="${GOVERNED_CODE_CLI_REPO:-quditmind/pathos}"
dir="${GOVERNED_CODE_CLI_DIR:-./.governedcode-cli}"

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
ext=""
[ "$os" = windows ] && ext=".exe"
asset="governedcode_${version}_${os}_${arch}${ext}"
base="https://github.com/${repo}/releases/download/v${version}"

mkdir -p "$dir"
cd "$dir"
curl -fsSL --proto '=https' --tlsv1.2 -o "$asset" "$base/$asset"
curl -fsSL --proto '=https' --tlsv1.2 -o checksums.txt "$base/checksums.txt"

expected="$(awk -v f="$asset" '$2 == f || $2 == "*" f { print $1 }' checksums.txt)"
if [ -z "$expected" ]; then
  echo "no checksum for $asset in checksums.txt" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual="$(sha256sum "$asset" | awk '{ print $1 }')"
else
  actual="$(shasum -a 256 "$asset" | awk '{ print $1 }')"
fi
if [ "$expected" != "$actual" ]; then
  echo "checksum mismatch for $asset" >&2
  exit 1
fi

if command -v cosign >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --tlsv1.2 -o checksums.txt.sigstore.json "$base/checksums.txt.sigstore.json"
  cosign verify-blob checksums.txt \
    --bundle checksums.txt.sigstore.json \
    --certificate-identity "https://github.com/${repo}/.github/workflows/release.yml@refs/tags/v${version}" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com >&2
fi

mv "$asset" "governedcode${ext}"
chmod +x "governedcode${ext}"
echo "Governed Code CLI ${version} (${os}/${arch}) verified" >&2
echo "$(pwd)/governedcode${ext}"
