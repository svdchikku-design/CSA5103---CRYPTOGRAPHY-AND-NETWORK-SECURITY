#!/bin/sh
cd "$(dirname "$0")" && mkdir -p outputs
python3 hill_cipher_mod36.py | tee outputs/run_log.txt
