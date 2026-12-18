---
layout: post
title: minimal
date: 2022-10-10 16:18
category: bpftools
author: yunwei37
tags: [bpftools, tracepoint, example, syscall]
summary: a minimal example of a BPF application installs a tracepoint handler which is triggered by write syscall
---


`minimal` is just that – a minimal practical BPF application example. It
doesn't use or require BPF CO-RE, so should run on quite old kernels. It
installs a tracepoint handler which is triggered once every second. It uses
`bpf_printk()` BPF helper to communicate with the world. 


```console
$ sudo ecli  examples/bpftools/minimal/package.json
Runing eBPF program...
```

To see it's output,
read `/sys/kernel/debug/tracing/trace_pipe` file as a root:

```shell
$ sudo cat /sys/kernel/debug/tracing/trace_pipe
           <...>-3840345 [010] d... 3220701.101143: bpf_trace_printk: BPF triggered from PID 3840345.
           <...>-3840345 [010] d... 3220702.101265: bpf_trace_printk: BPF triggered from PID 3840345.
```

`minimal` is great as a bare-bones experimental playground to quickly try out
new ideas or BPF features.

## Compile and Run

 

Compile:

```console
# for x86_64 and aarch64
docker run -it -v `pwd`/:/src/ ghcr.io/eunomia-bpf/ecc-`uname -m`:latest
```

or compile with `ecc`:

```console
$ ecc minimal.bpf.c
Compiling bpf object...
Packing ebpf object and config into package.json...
```

Run:

```console
sudo ecli run ./package.json
```

## Kernels without BTF

`minimal.bpf.c` includes only UAPI headers (`linux/bpf.h`) and libbpf's
helpers, not `vmlinux.h`, and reads no kernel structure through
`BPF_CORE_READ`. The object `ecc` builds from it therefore has no CO-RE
relocations (`core_relo_len` is 0 in its `.BTF.ext` header), and `ecli` loads
it on a kernel built without `CONFIG_DEBUG_INFO_BTF`, where
`/sys/kernel/btf/vmlinux` does not exist.

The same holds for your own program when it follows the same rules:

- include the headers of the kernel you target instead of `vmlinux.h`, and
  pass their location to `ecc` with `--additional-cflags` (`-a`), for example
  `ecc --additional-cflags=-I/path/to/kernel/headers prog.bpf.c` (write the
  value after `=`, because it starts with `-`);
- read kernel memory with `bpf_probe_read_kernel()`, not with
  `BPF_CORE_READ()` or other `bpf_core_*` helpers;
- avoid program types that need the kernel's BTF by nature, such as
  `fentry`/`fexit`, `lsm`, `tp_btf` and `struct_ops`.

The program is then tied to the headers it was built against, as with bcc. A
program that does use CO-RE still needs the kernel's BTF; for kernels without
it, build the package with `ecc --btfgen` to ship tailored BTF, or set
`BTF_FILE_PATH` when running it.
