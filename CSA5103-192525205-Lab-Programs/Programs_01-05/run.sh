#!/bin/sh
cd "$(dirname "$0")"
for n in 1 2 3 4 5; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
