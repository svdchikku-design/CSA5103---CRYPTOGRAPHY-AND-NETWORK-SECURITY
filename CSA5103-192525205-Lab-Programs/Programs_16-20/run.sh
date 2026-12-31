#!/bin/sh
cd "$(dirname "$0")"
for n in 16 17 18 19 20; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
