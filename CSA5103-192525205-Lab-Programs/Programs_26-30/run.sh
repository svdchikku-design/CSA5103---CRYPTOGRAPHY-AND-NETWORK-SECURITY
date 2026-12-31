#!/bin/sh
cd "$(dirname "$0")"
for n in 26 27 28 29 30; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
