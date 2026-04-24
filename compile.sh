#!/bin/bash -eu
files=("task" "loop_based_task")

for f in "${files[@]}"; do
  clang -I/usr/include/bpf \
        -I../scx/build/scheds/c/scx_priority.p/ \
        -O0 -g -Wall \
        -c "${f}.c" -o "${f}.o"

  clang -I/usr/include/bpf \
        -I../scx/build/scheds/c/scx_priority.p/ \
        -O0 -g -Wall \
        "${f}.o" -o "${f}" -lbpf

  rm "${f}.o"
done
