#!/bin/sh
cd "$(dirname "$0")" && mkdir -p outputs
python3 transposition_integrity.py | tee outputs/run_log.txt
