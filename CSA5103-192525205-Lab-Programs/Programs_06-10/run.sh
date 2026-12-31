#!/bin/sh
cd "$(dirname "$0")"
for n in 6 7 8 9 10; do
  echo "== Program $n"
  gcc -std=c99 program$n.c -o program$n -lm && ./program$n
done
