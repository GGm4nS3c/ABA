#!/usr/bin/env bash
set -euo pipefail

APT_GET=(apt-get -o Acquire::Retries=5 -o Acquire::http::Timeout=60 -o Acquire::https::Timeout=60)

"${APT_GET[@]}" update
"${APT_GET[@]}" install -y --no-install-recommends \
  binutils \
  binwalk \
  build-essential \
  bzip2 \
  ca-certificates \
  cpio \
  curl \
  e2fsprogs \
  erofs-utils \
  file \
  jq \
  less \
  libmagic1 \
  lz4 \
  openjdk-17-jre-headless \
  openssl \
  p7zip-full \
  pkg-config \
  procps \
  ripgrep \
  squashfs-tools \
  tar \
  unzip \
  xz-utils \
  zip

for package_name in aapt android-sdk-libsparse-utils apktool radare2; do
  "${APT_GET[@]}" install -y --no-install-recommends "$package_name" || true
done

rm -rf /var/lib/apt/lists/*
