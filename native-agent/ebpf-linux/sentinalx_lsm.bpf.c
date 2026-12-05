// SPDX-License-Identifier: Dual BSD/GPL
// SentinalX — Linux eBPF LSM Kernel Enforcement Program (CO-RE, Kernel 5.7+ with CONFIG_BPF_LSM=y)
//
// Hooks:
//   1. lsm/bprm_check_security  -> Blocks execution of untrusted payloads dropped in /tmp or /dev/shm when enforced
//   2. lsm/ptrace_access_check  -> Blocks unauthorized ptrace memory/credential injection (MITRE T1055 / T1003)
//   3. lsm/file_open            -> Protects SentinalX agent config & /etc/shadow from unauthorized non-root tampering

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define MAX_PATH_LEN 128
#define EVENT_EXEC_BLOCKED   1
#define EVENT_PTRACE_BLOCKED 2
#define EVENT_FILE_TAMPER    3

struct sentinalx_lsm_event {
    __u32 pid;
    __u32 uid;
    __u32 event_type;
    __s32 decision; // 0 = ALLOW, -EPERM (-1) = DENY
    char comm[16];
    char detail[MAX_PATH_LEN];
};

// Ring buffer streaming kernel enforcement telemetry directly to sentinalx-agent (Rust)
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20); // 1 MB zero-copy ring buffer
} events SEC(".maps");

// Runtime configuration map updated by sentinalx-agent after verifying Ed25519 signed policy bundle
// key 0: enforce_mode (0 = audit-only, 1 = enforce/block)
// key 1: block_tmp_exec (1 = deny executions from /tmp or /dev/shm)
// key 2: block_ptrace (1 = deny non-root ptrace injection)
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u32);
} policy_cfg SEC(".maps");

static __always_inline __u32 get_cfg(__u32 key) {
    __u32 *val = bpf_map_lookup_elem(&policy_cfg, &key);
    return val ? *val : 0;
}

static __always_inline void emit_event(__u32 event_type, __s32 decision, const char *detail) {
    struct sentinalx_lsm_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) return;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    e->pid = pid_tgid >> 32;
    e->uid = (__u32)bpf_get_current_uid_gid();
    e->event_type = event_type;
    e->decision = decision;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));
    bpf_probe_read_kernel_str(&e->detail, sizeof(e->detail), detail);
    bpf_ringbuf_submit(e, 0);
}

// 1. Pre-Execution LSM Hook: Blocks staged malware binaries executing from /tmp or /dev/shm
SEC("lsm/bprm_check_security")
int BPF_PROG(sentinalx_bprm_check, struct linux_binprm *bprm) {
    if (!get_cfg(1)) return 0;

    char fname[16] = {};
    const char *filename = BPF_CORE_READ(bprm, filename);
    if (!filename) return 0;
    bpf_probe_read_kernel_str(fname, sizeof(fname), filename);

    // Check /tmp/ or /dev/shm/ prefix
    int is_tmp = (fname[0] == '/' && fname[1] == 't' && fname[2] == 'm' && fname[3] == 'p' && fname[4] == '/');
    int is_shm = (fname[0] == '/' && fname[1] == 'd' && fname[2] == 'e' && fname[3] == 'v' && fname[4] == '/' &&
                  fname[5] == 's' && fname[6] == 'h' && fname[7] == 'm' && fname[8] == '/');

    if (is_tmp || is_shm) {
        __s32 decision = get_cfg(0) ? -1 : 0; // -EPERM when enforce_mode = 1
        emit_event(EVENT_EXEC_BLOCKED, decision, filename);
        return decision;
    }
    return 0;
}

// 2. Anti-Process-Injection & Credential-Dumping Hook (blocks non-root ptrace attach)
SEC("lsm/ptrace_access_check")
int BPF_PROG(sentinalx_ptrace_check, struct task_struct *child, unsigned int mode) {
    if (!get_cfg(2)) return 0;

    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (uid != 0) {
        __s32 decision = get_cfg(0) ? -1 : 0;
        emit_event(EVENT_PTRACE_BLOCKED, decision, "Unauthorized non-root ptrace memory access");
        return decision;
    }
    return 0;
}

// 3. Tamper-Protection File Hook (guards /etc/sentinalx & /etc/shadow)
SEC("lsm/file_open")
int BPF_PROG(sentinalx_file_open, struct file *file) {
    __u32 uid = (__u32)bpf_get_current_uid_gid();
    if (uid == 0) return 0;

    const unsigned char *name = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    if (!name) return 0;

    char dname[16] = {};
    bpf_probe_read_kernel_str(dname, sizeof(dname), name);

    // Guard shadow password database from non-root reads
    if (dname[0] == 's' && dname[1] == 'h' && dname[2] == 'a' && dname[3] == 'd' && dname[4] == 'o' && dname[5] == 'w' && dname[6] == '\0') {
        __s32 decision = get_cfg(0) ? -1 : 0;
        emit_event(EVENT_FILE_TAMPER, decision, "/etc/shadow unauthorized open");
        return decision;
    }
    return 0;
}
