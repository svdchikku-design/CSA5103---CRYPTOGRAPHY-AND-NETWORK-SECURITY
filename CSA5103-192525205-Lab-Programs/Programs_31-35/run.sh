#!/bin/sh
cd "$(dirname "$0")"
for n in 31 32 33 34 35; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
