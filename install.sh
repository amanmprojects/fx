#!/bin/sh
# One-command installer for the fx fork at amanmprojects/fx.
# Usage: curl -fsSL https://raw.githubusercontent.com/amanmprojects/fx/custom-openai-providers/install.sh | bash
set -eu

repo="amanmprojects/fx"
tag="${FX_INSTALL_TAG:-v0.0.5-custom-providers}"
install_dir="${FX_INSTALL_DIR:-$HOME/.fx-fork/bin}"

case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) asset="fx-x86_64-linux.tar.gz" ;;
    Linux/aarch64 | Linux/arm64) asset="fx-aarch64-linux.tar.gz" ;;
    Darwin/arm64) asset="fx-aarch64-macos.tar.gz" ;;
    Darwin/x86_64) asset="fx-x86_64-macos.tar.gz" ;;
    *)
        echo "fx install: unsupported platform $(uname -s)/$(uname -m)" >&2
        exit 1
        ;;
esac

url="https://github.com/${repo}/releases/download/${tag}/${asset}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "Downloading ${url}"
curl -fsSL "$url" -o "$tmp/fx.tar.gz"
tar -xzf "$tmp/fx.tar.gz" -C "$tmp"

mkdir -p "$install_dir"
mv "$tmp/fx" "$install_dir/fx"
chmod +x "$install_dir/fx"

case ":$PATH:" in
    *":$install_dir:"*) ;;
    *)
        echo
        echo "Add fx to your PATH by adding this to your shell profile:"
        echo "  export PATH=\"$install_dir:\$PATH\""
        ;;
esac

echo
echo "Installed $(bash -c "\"$install_dir/fx\" --version 2>/dev/null || true") to $install_dir/fx"
