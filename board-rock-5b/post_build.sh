#!/bin/sh

TARGET_DIR="$1"

# btrfs is ~1.1M uncompressed. Drop it for now as we only need mkfs.btrfs
rm -f "${TARGET_DIR}/usr/bin/btrfs"
