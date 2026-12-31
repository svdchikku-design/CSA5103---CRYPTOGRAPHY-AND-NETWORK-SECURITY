#!/bin/sh
cd "$(dirname "$0")"
for n in 36 37 38 39 40; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
