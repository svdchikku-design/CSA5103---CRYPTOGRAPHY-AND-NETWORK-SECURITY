#!/bin/sh
cd "$(dirname "$0")" && mkdir -p outputs
python3 ciphers_and_cryptanalysis.py | tee outputs/run_log.txt
