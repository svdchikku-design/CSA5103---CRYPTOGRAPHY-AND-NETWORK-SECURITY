#!/bin/sh
cd "$(dirname "$0")"
for n in 21 22 23 24 25; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
