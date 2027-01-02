#!/bin/sh
cd "$(dirname "$0")"
for t in Task??; do echo "== $t"; sh $t/run.sh || exit 1; done
