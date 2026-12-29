#!/bin/sh
set -eu
cd "$(dirname "$0")"
python3 prepare_release.py
