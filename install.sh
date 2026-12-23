#!/usr/bin/env bash
set -euo pipefail

REPO="WPoets/awxops"
INSTALL_DIR="/usr/local/bin"
BIN_PATH="${INSTALL_DIR}/awxops"
AWXOPS_REL_VERSION="${AWXOPS_VERSION:-latest}"
CREATE_WO_SYMLINK="auto"
INSTALL_STACK=0

usage() {
    cat <<'EOF'
Install awxops prebuilt release binary on Ubuntu/Debian (amd64 & arm64).

Usage:
  curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/install.sh | sudo bash
  curl -fsSL https://github.com/WPoets/awxops/releases/latest/download/install.sh | sudo bash -s -- [OPTIONS]

Options:
  --version <tag|latest>   Install a specific release tag (e.g. v0.1.0) or latest (default)
  --wo                     Create/overwrite /usr/local/bin/wo symlink to awxops
  --no-wo                  Do not create /usr/local/bin/wo symlink
  --stack                  Also run `awxops stack install --yes` after installing the binary
  -h, --help               Show this help
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --version)
            AWXOPS_REL_VERSION="${2:-}"
            if [ -z "$AWXOPS_REL_VERSION" ]; then
                echo "Error: --version requires an argument" >&2
                exit 2
            fi
            shift 2
            ;;
        --version=*)
            AWXOPS_REL_VERSION="${1#*=}"
            shift
            ;;
        --wo)
            CREATE_WO_SYMLINK="yes"
            shift
            ;;
        --no-wo)
            CREATE_WO_SYMLINK="no"
            shift
            ;;
        --stack)
            INSTALL_STACK=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

OS_NAME="$(uname -s)"
if [ "$OS_NAME" != "Linux" ]; then
    echo "Error: awxops supports Linux servers only (detected: $OS_NAME)." >&2
    exit 1
fi

ARCH_RAW="$(dpkg --print-architecture 2>/dev/null || uname -m)"
case "$ARCH_RAW" in
    amd64|x86_64) ARCH="amd64" ;;
    arm64|aarch64) ARCH="arm64" ;;
    *)
        echo "Error: unsupported architecture '$ARCH_RAW' (supported: amd64, arm64)." >&2
        exit 1
        ;;
esac

if [ -r /etc/os-release ]; then
    OS_KEY="$(
        # shellcheck disable=SC1091
        . /etc/os-release
        printf '%s:%s' "${ID:-}" "${VERSION_ID:-}"
    )"
    case "$OS_KEY" in
        ubuntu:22.04|ubuntu:24.04|ubuntu:26.04|debian:12|debian:13) ;;
        *)
            echo "Warning: ${OS_KEY} is outside the tested Ubuntu 22.04/24.04/26.04 & Debian 12/13 matrix." >&2
            ;;
    esac
fi

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        SUDO="sudo"
    else
        echo "Error: root privileges or sudo are required to install into ${INSTALL_DIR}." >&2
        exit 3
    fi
fi

download_file() {
    local url="$1"
    local dest="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$dest"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dest" "$url"
    else
        echo "Error: curl or wget is required." >&2
        exit 1
    fi
}

if [ "$AWXOPS_REL_VERSION" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
    case "$AWXOPS_REL_VERSION" in
        v*) ;;
        *) AWXOPS_REL_VERSION="v${AWXOPS_REL_VERSION}" ;;
    esac
    BASE_URL="https://github.com/${REPO}/releases/download/${AWXOPS_REL_VERSION}"
fi

ASSET="awxops-linux-${ARCH}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${ASSET} (${AWXOPS_REL_VERSION})..."
download_file "${BASE_URL}/${ASSET}" "${TMP_DIR}/${ASSET}"
download_file "${BASE_URL}/SHA256SUMS.txt" "${TMP_DIR}/SHA256SUMS.txt"

echo "Verifying SHA-256 checksum..."
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$TMP_DIR" && grep " ${ASSET}$" SHA256SUMS.txt | sha256sum -c -)
elif command -v shasum >/dev/null 2>&1; then
    (cd "$TMP_DIR" && grep " ${ASSET}$" SHA256SUMS.txt | shasum -a 256 -c -)
else
    echo "Warning: sha256sum not found; skipping checksum verification." >&2
fi

$SUDO mkdir -p "$INSTALL_DIR"
$SUDO install -m 0755 "${TMP_DIR}/${ASSET}" "$BIN_PATH"

if [ "$CREATE_WO_SYMLINK" = "yes" ]; then
    $SUDO ln -sf "$BIN_PATH" "${INSTALL_DIR}/wo"
elif [ "$CREATE_WO_SYMLINK" = "auto" ] && ! command -v wo >/dev/null 2>&1; then
    $SUDO ln -s "$BIN_PATH" "${INSTALL_DIR}/wo"
fi

echo "Installed $("$BIN_PATH" --version) to ${BIN_PATH}"

if [ "$INSTALL_STACK" -eq 1 ]; then
    echo "Installing awxops LEMP + Redis stack..."
    $SUDO "$BIN_PATH" stack install --yes
else
    echo ""
    echo "Next steps:"
    echo "  sudo awxops stack install --yes"
    echo "  sudo awxops site create example.com --wpfc -le --hsts"
fi
