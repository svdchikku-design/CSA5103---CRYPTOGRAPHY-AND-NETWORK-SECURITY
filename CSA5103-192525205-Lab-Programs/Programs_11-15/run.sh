#!/bin/sh
cd "$(dirname "$0")"
for n in 11 12 13 14 15; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
