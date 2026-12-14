# Assets

Here are assets that will be used when testing.

- `bootstrap.json`: The skeleton JSON of the bootstrap example, from wasm-bpf
- `runqlat.json`: The skeleton of the runqlat example

For `simple_prog_xx`, see `README.md` in the corresponding folder.

`skeleton_meta/mixed.bpf.o` is built from `skeleton_meta/mixed.bpf.c` with
`clang -g -O2 -target bpf -c mixed.bpf.c -o mixed.bpf.o`, and
`skeleton_meta/mixed.skel.json` is the unmodified output of
`bpftool gen skeleton mixed.bpf.o -j` from `third_party/bpftool`.
