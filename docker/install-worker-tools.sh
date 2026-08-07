#!/usr/bin/env bash
set -euo pipefail

TOOLS_DIR="${SCANNER_TOOLS_DIR:-/opt/scanner/tools/bin}"
CAPA_RULES_DIR="${SCANNER_CAPA_RULES_DIR:-/opt/scanner/capa-rules}"
CAPA_RULES_VERSION="${CAPA_RULES_VERSION:-v9.4.0}"
TOOL_VENV="/opt/scanner/tool-venv"
VENDOR_TOOLS_DIR="${VENDOR_TOOLS_DIR:-/tmp/vendor-tools}"

mkdir -p "$TOOLS_DIR" "$CAPA_RULES_DIR" /opt/scanner/downloads

download_file() {
  local url="$1"
  local destination="$2"
  local partial="${destination}.part"

  mkdir -p "$(dirname "$destination")"
  rm -f "$partial"
  curl \
    --fail \
    --http1.1 \
    --location \
    --silent \
    --show-error \
    --retry 6 \
    --retry-all-errors \
    --retry-delay 3 \
    --connect-timeout 30 \
    --max-time 900 \
    --output "$partial" \
    "$url"
  test -s "$partial"
  mv -f "$partial" "$destination"
}

install_release_tool() {
  local url="$1"
  local binary_name="$2"
  local tmp_dir
  local binary_path

  tmp_dir="$(mktemp -d)"
  download_file "$url" "$tmp_dir/tool.tar.gz"
  tar -xzf "$tmp_dir/tool.tar.gz" -C "$tmp_dir"
  binary_path="$(find "$tmp_dir" -type f -name "$binary_name" -perm /111 | head -1)"
  if [ -z "$binary_path" ]; then
    binary_path="$(find "$tmp_dir" -type f -name "$binary_name" | head -1)"
  fi
  if [ -z "$binary_path" ]; then
    echo "Unable to find $binary_name in $url" >&2
    rm -rf "$tmp_dir"
    return 1
  fi
  install -m 0755 "$binary_path" "$TOOLS_DIR/$binary_name"
  rm -rf "$tmp_dir"
}

python -m venv "$TOOL_VENV"
"$TOOL_VENV/bin/python" -m pip install --upgrade pip setuptools wheel
"$TOOL_VENV/bin/python" -m pip install apkleaks unblob flare-capa flare-floss
for tool_name in apkleaks unblob capa floss; do
  if [ -x "$TOOL_VENV/bin/$tool_name" ]; then
    ln -sf "$TOOL_VENV/bin/$tool_name" "$TOOLS_DIR/$tool_name"
  fi
done

if ! find "$CAPA_RULES_DIR" -type f \( -name '*.yml' -o -name '*.yaml' \) -print -quit | grep -q .; then
  tmp_dir="$(mktemp -d)"
  download_file "https://github.com/mandiant/capa-rules/archive/refs/tags/${CAPA_RULES_VERSION}.zip" /opt/scanner/downloads/capa-rules.zip
  unzip -q /opt/scanner/downloads/capa-rules.zip -d "$tmp_dir"
  rules_root="$(find "$tmp_dir" -maxdepth 1 -type d -name 'capa-rules-*' | head -1)"
  if [ -z "$rules_root" ]; then
    echo "Unable to find capa rules in ${CAPA_RULES_VERSION}" >&2
    rm -rf "$tmp_dir"
    exit 1
  fi
  rm -rf "$CAPA_RULES_DIR"
  mkdir -p "$CAPA_RULES_DIR"
  cp -a "$rules_root"/. "$CAPA_RULES_DIR"/
  rm -rf "$tmp_dir"
fi

if command -v simg2img >/dev/null 2>&1; then ln -sf "$(command -v simg2img)" "$TOOLS_DIR/simg2img"; fi
if command -v fsck.erofs >/dev/null 2>&1; then ln -sf "$(command -v fsck.erofs)" "$TOOLS_DIR/fsck.erofs"; fi
if command -v lz4 >/dev/null 2>&1; then ln -sf "$(command -v lz4)" "$TOOLS_DIR/lz4"; fi
if command -v binwalk >/dev/null 2>&1; then ln -sf "$(command -v binwalk)" "$TOOLS_DIR/binwalk"; fi
if command -v apktool >/dev/null 2>&1; then ln -sf "$(command -v apktool)" "$TOOLS_DIR/apktool"; fi
if command -v rabin2 >/dev/null 2>&1; then ln -sf "$(command -v rabin2)" "$TOOLS_DIR/rabin2"; fi

if [ ! -x "$TOOLS_DIR/jadx" ]; then
  download_file "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" /opt/scanner/downloads/jadx.zip
  mkdir -p /opt/scanner/jadx
  unzip -q /opt/scanner/downloads/jadx.zip -d /opt/scanner/jadx
  ln -sf /opt/scanner/jadx/bin/jadx "$TOOLS_DIR/jadx"
fi

if [ ! -x "$TOOLS_DIR/apktool" ]; then
  download_file "https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool" "$TOOLS_DIR/apktool"
  download_file "https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_${APKTOOL_VERSION}.jar" "$TOOLS_DIR/apktool.jar"
  chmod +x "$TOOLS_DIR/apktool"
fi

install_release_tool "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" "gitleaks"
install_release_tool "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" "trufflehog"
install_release_tool "https://github.com/ssut/payload-dumper-go/releases/download/${PAYLOAD_DUMPER_GO_VERSION}/payload-dumper-go_${PAYLOAD_DUMPER_GO_VERSION}_linux_amd64.tar.gz" "payload-dumper-go"

syft_release="${SYFT_VERSION#v}"
grype_release="${GRYPE_VERSION#v}"
install_release_tool \
  "https://github.com/anchore/syft/releases/download/${SYFT_VERSION}/syft_${syft_release}_linux_amd64.tar.gz" \
  "syft"
install_release_tool \
  "https://github.com/anchore/grype/releases/download/${GRYPE_VERSION}/grype_${grype_release}_linux_amd64.tar.gz" \
  "grype"

if [ -f "$VENDOR_TOOLS_DIR/avbtool" ]; then
  install -m 0755 "$VENDOR_TOOLS_DIR/avbtool" "$TOOLS_DIR/avbtool"
fi
if [ -f "$VENDOR_TOOLS_DIR/unpack_bootimg.py" ]; then
  install -m 0755 "$VENDOR_TOOLS_DIR/unpack_bootimg.py" "$TOOLS_DIR/unpack_bootimg.py"
fi

cat > "$TOOLS_DIR/apkanalyzer" <<'SH'
#!/usr/bin/env bash
set -euo pipefail

if [ "${1:-}" = "manifest" ] && [ "${2:-}" = "application-id" ] && [ -n "${3:-}" ]; then
  if command -v aapt >/dev/null 2>&1; then
    aapt dump badging "$3" | sed -n "s/^package: name='\([^']*\)'.*/\1/p" | head -1
    exit 0
  fi
fi

echo "apkanalyzer fallback only supports: manifest application-id <apk>" >&2
exit 2
SH
chmod +x "$TOOLS_DIR/apkanalyzer"

if [ ! -x "$TOOLS_DIR/rabin2" ]; then
  cat > "$TOOLS_DIR/rabin2" <<'SH'
#!/usr/bin/env bash
set -euo pipefail

mode="${1:-}"
sample="${2:-}"
case "$mode" in
  -I)
    file "$sample"
    readelf -h "$sample" 2>/dev/null || true
    ;;
  -zz)
    strings -a "$sample"
    ;;
  *)
    echo "rabin2 fallback supports only -I and -zz" >&2
    exit 2
    ;;
esac
SH
  chmod +x "$TOOLS_DIR/rabin2"
fi

chmod +x "$TOOLS_DIR"/* || true
rm -rf /opt/scanner/downloads
