#!/bin/sh
cd "$(dirname "$0")" && mkdir -p outputs
python3 steganography.py | tee outputs/run_log.txt
