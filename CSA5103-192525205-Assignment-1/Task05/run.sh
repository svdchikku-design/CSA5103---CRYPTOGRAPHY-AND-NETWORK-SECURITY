#!/bin/sh
cd "$(dirname "$0")" && mkdir -p outputs
python3 image_encryption.py | tee outputs/run_log.txt
