#!/bin/sh
cd "$(dirname "$0")" && mkdir -p outputs
python3 risk_analysis.py | tee outputs/run_log.txt
