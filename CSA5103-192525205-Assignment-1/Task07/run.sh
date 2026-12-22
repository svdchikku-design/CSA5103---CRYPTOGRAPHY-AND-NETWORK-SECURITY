#!/bin/sh
cd "$(dirname "$0")" && mkdir -p outputs
python3 access_control.py | tee outputs/run_log.txt
