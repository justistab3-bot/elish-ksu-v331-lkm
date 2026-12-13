#!/usr/bin/env python3
import re, sys

EXPECTED = {
    "MOD_STATE": 0x0,
    "MOD_NAME": 0x18,
    "MOD_MKOBJ_KOBJ": 0x50,
    "MOD_MKOBJ_MOD": 0xb0,
    "MOD_INIT": 0x170,
    "MOD_INIT_BASE": 0x1d0,
    "CRED_EUID": 0x14,
    "CRED_EGID": 0x18,
    "CRED_FSUID": 0x1c,
    "CRED_FSGID": 0x20,
    "CRED_SECURITY": 0x78,
    "CRED_USER": 0x80,
    "CRED_GROUP_INFO": 0x90,
    "CRED_NON_RCU": 0x98,
    "CRED_SIZE": 0xa8,
    "TASK_TI_FLAGS": 0x0,
    "TASK_TI_ADDR_LIMIT": 0x40,
    "TASK_STACK": 0x60,
    "TASK_FLAGS": 0x6c,
    "TASK_CPU": 0x84,
    "TASK_ON_RQ": 0xa8,
    "TASK_STATIC_PRIO": 0xb0,
    "TASK_SE": 0x100,
    "TASK_RT": 0x340,
    "TASK_DL": 0x468,
    "TASK_POLICY": 0x560,
    "TASK_NR_CPUS_ALLOWED": 0x564,
    "TASK_CPUS_ALLOWED": 0x568,
    "TASK_RCU_NESTING": 0x578,
    "TASK_SCHED_INFO": 0x5d8,
    "TASK_TASKS": 0x5f8,
    "TASK_MM": 0x648,
    "TASK_THREAD_PID": 0x760,
    "TASK_THREAD_NODE": 0x7b8,
    "TASK_REAL_CRED": 0x8a0,
    "TASK_CRED": 0x8a8,
    "TASK_COMM": 0x8b0,
    "TASK_FS": 0x8e0,
    "TASK_FILES": 0x8e8,
    "TASK_NSPROXY": 0x8f0,
    "TASK_SIGNAL": 0x8f8,
    "TASK_SIGHAND": 0x900,
    "TASK_WORKS": 0x950,
    "TASK_SECCOMP_MODE": 0x968,
    "TASK_SECCOMP_FILTER": 0x970,
    "TASK_ALLOC_LOCK": 0x988,
    "TASK_PI_LOCK": 0x98c,
    "TASK_PAGEFAULT_DIS": 0xbb8,
    "TASK_SIZE_BYTES": 0x1240,
    "INODE_SIZE": 0x2d8,
    "INODE_I_MODE": 0x0,
    "INODE_I_FLAGS": 0xc,
    "INODE_I_SB": 0x28,
    "INODE_I_MAPPING": 0x30,
    "INODE_I_SECURITY": 0x38,
    "INODE_I_SIZE": 0x50,
    "INODE_I_FSNOTIFY_MARKS": 0x2a8,
    "AS_GFP_MASK": 0xc0,
    "AS_PRIVATE_LIST": 0xc8,
    "AS_WB_ERR": 0xe0,
    "MM_PGD": 0x40,
    "MM_USERS": 0x48,
    "FILE_F_PATH": 0x10,
    "FILE_F_INODE": 0x20,
    "FILE_F_OP": 0x28,
    "FILE_F_COUNT": 0x38,
    "FILE_F_FLAGS": 0x40,
    "FILE_F_MODE": 0x44,
    "FILE_F_MAPPING": 0xf0,
    "FOPS_OPEN": 0x68,
    "FOPS_FLUSH": 0x70,
    "FOPS_FADVISE": 0xf8,
    "DENTRY_D_INODE": 0x30,
    "DENTRY_D_OP": 0x60,
    "DENTRY_D_SB": 0x68,
    "VFSMOUNT_MNT_SB": 0x8,
    "SB_SIZE": 0x6c0,
    "SB_S_FS_INFO": 0x450,
    "NSPROXY_MNT_NS": 0x18,
    "FS_STRUCT_PWD": 0x28,
    "KPROBE_ADDR": 0x28,
    "KPROBE_SYMBOL_NAME": 0x30,
    "KPROBE_OFFSET": 0x38,
    "FSNOTIFY_MARK_MASK": 0x0,
    "FSNOTIFY_MARK_GROUP": 0x8,
    "SEC_HOOK_LIST_SZ": 0x28,
    "SE_ENFORCING": 0x0,
    "SE_CHECKREQPROT": 0x1,
    "SE_INITIALIZED": 0x2,
    "SE_AVC": 0x10,
    "SE_SS": 0x18,
    "SE_STATE_SZ": 0x20,
    "SS_SIDTAB": 0x0,
    "SS_POLICYDB": 0x8,
    "SS_POLICY_RWLOCK": 0x1f8,
    "SS_LATEST_GRANTING": 0x200,
    "SS_STATUS_PAGE": 0x218,
    "SS_STATUS_LOCK": 0x220,
    "POLICYDB_LEN": 0x1d8,
    "PT_REGS_ORIG_X0": 0x110,
    "PT_REGS_SYSCALLNO": 0x118,
    "PT_REGS_SIZE": 0x140,
    "THREAD_SIZE_VAL": 0x4000,
    "SIGNAL_THREAD_HEAD": 0x10,
    "SIGHAND_SIGLOCK": 0x808,
    "TIF_SECCOMP_VAL": 11,
}

asm = open(sys.argv[1]).read()
found = {}
for m in re.finditer(r'->(\w+)\s+#?(\d+)', asm):
    found[m.group(1)] = int(m.group(2))

mismatches = 0
print(f"{'FIELD':22s} {'ACTUAL':>10s} {'BOOT.IMG':>10s} {'DELTA':>10s}  STATUS")
print("-" * 64)
for k, exp in EXPECTED.items():
    act = found.get(k)
    if act is None:
        print(f"{k:22s} {'MISSING':>10s} {hex(exp):>10s} {'?':>10s}  FAIL")
        mismatches += 1
    else:
        delta = act - exp
        status = "OK" if delta == 0 else "MISMATCH"
        if delta != 0:
            mismatches += 1
        print(f"{k:22s} {hex(act):>10s} {hex(exp):>10s} {delta:+10d}  {status}")

for extra in ("MOD_SIZE", "NR_SYSCALLS_VAL"):
    if extra in found:
        print(f"{extra:22s} {hex(found[extra]):>10s} (info)")

print(f"\nTotal mismatches: {mismatches}")
sys.exit(1 if mismatches else 0)
