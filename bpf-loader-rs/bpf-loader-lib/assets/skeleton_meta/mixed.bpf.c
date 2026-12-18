// SPDX-License-Identifier: MIT
// Covers what the skeleton generator handles: padding, static variables,
// custom data sections, .kconfig externs, struct and function pointer types.
#include <linux/bpf.h>
#include <stdbool.h>
#include <bpf/bpf_helpers.h>

struct pair {
	int a;
	long b;
};

char c1 = 1;
long long ll1 = 2;
short s1 = 3;
static int hidden = 4;
const volatile char rc = 5;
const volatile struct pair rpair = { 1, 2 };
const volatile unsigned long rlong = 6;
int custom_data SEC(".data.custom") = 7;
char custom_bss_buf[3] SEC(".bss.custom");
int custom_bss_int SEC(".bss.custom");
extern int LINUX_KERNEL_VERSION __kconfig;
extern bool CONFIG_BPF_SYSCALL __kconfig __weak;
int (*fp)(int, char *);

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8);
	__type(key, int);
	__type(value, int);
} m SEC(".maps");

SEC("tp/syscalls/sys_enter_write")
int handle(void *ctx)
{
	hidden++;
	bpf_printk("%d %d %d", c1 + ll1 + s1 + rc + rpair.a + rlong,
		   custom_data + custom_bss_buf[0] + custom_bss_int,
		   LINUX_KERNEL_VERSION + CONFIG_BPF_SYSCALL + hidden);
	return 0;
}

SEC("kprobe/do_unlinkat")
int kp(void *ctx)
{
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
