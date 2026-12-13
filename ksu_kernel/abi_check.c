#include <linux/module.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/mm_types.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/fs_struct.h>
#include <linux/nsproxy.h>
#include <linux/kprobes.h>
#include <linux/fsnotify_backend.h>
#include <linux/dcache.h>
#include <linux/seccomp.h>
#include <linux/lsm_hooks.h>
#include <asm/ptrace.h>
#include <asm/thread_info.h>
#include <asm/unistd.h>
#include "security.h"
#include "ss/services.h"
#include "ss/policydb.h"

/*
 * Ground-truth struct ABI assertions derived by disassembling boot.img
 * (4.19.325-perf-gc22fd1a13cba). Enabled once ABI alignment is confirmed
 * via scripts/abi_probe.c (set KSU_STRICT_ABI=1).
 */
#ifdef KSU_STRICT_ABI
static void __used ksu_elish_abi_assertions(void)
{
    /* struct module */
    BUILD_BUG_ON(offsetof(struct module, state) != 0x0);
    BUILD_BUG_ON(offsetof(struct module, name) != 0x18);
    BUILD_BUG_ON(offsetof(struct module, mkobj.kobj) != 0x50);
    BUILD_BUG_ON(offsetof(struct module, mkobj.mod) != 0xb0);
    BUILD_BUG_ON(offsetof(struct module, init) != 0x170);
    BUILD_BUG_ON(offsetof(struct module, init_layout.base) != 0x1d0);

    /* struct cred */
    BUILD_BUG_ON(offsetof(struct cred, euid) != 0x14);
    BUILD_BUG_ON(offsetof(struct cred, egid) != 0x18);
    BUILD_BUG_ON(offsetof(struct cred, fsuid) != 0x1c);
    BUILD_BUG_ON(offsetof(struct cred, fsgid) != 0x20);
    BUILD_BUG_ON(offsetof(struct cred, security) != 0x78);
    BUILD_BUG_ON(offsetof(struct cred, user) != 0x80);
    BUILD_BUG_ON(offsetof(struct cred, group_info) != 0x90);
    BUILD_BUG_ON(offsetof(struct cred, non_rcu) != 0x98);
    BUILD_BUG_ON(sizeof(struct cred) != 0xa8);

    /* struct task_struct */
    BUILD_BUG_ON(offsetof(struct task_struct, thread_info.flags) != 0x0);
    BUILD_BUG_ON(offsetof(struct task_struct, thread_info.addr_limit) != 0x40);
    BUILD_BUG_ON(offsetof(struct task_struct, stack) != 0x60);
    BUILD_BUG_ON(offsetof(struct task_struct, flags) != 0x6c);
    BUILD_BUG_ON(offsetof(struct task_struct, cpu) != 0x84);
    BUILD_BUG_ON(offsetof(struct task_struct, on_rq) != 0xa8);
    BUILD_BUG_ON(offsetof(struct task_struct, static_prio) != 0xb0);
    BUILD_BUG_ON(offsetof(struct task_struct, se) != 0x100);
    BUILD_BUG_ON(offsetof(struct task_struct, rt) != 0x340);
    BUILD_BUG_ON(offsetof(struct task_struct, dl) != 0x468);
    BUILD_BUG_ON(offsetof(struct task_struct, policy) != 0x560);
    BUILD_BUG_ON(offsetof(struct task_struct, nr_cpus_allowed) != 0x564);
    BUILD_BUG_ON(offsetof(struct task_struct, cpus_allowed) != 0x568);
    BUILD_BUG_ON(offsetof(struct task_struct, rcu_read_lock_nesting) != 0x578);
    BUILD_BUG_ON(offsetof(struct task_struct, sched_info) != 0x5d8);
    BUILD_BUG_ON(offsetof(struct task_struct, tasks) != 0x5f8);
    BUILD_BUG_ON(offsetof(struct task_struct, mm) != 0x648);
    BUILD_BUG_ON(offsetof(struct task_struct, thread_pid) != 0x760);
    BUILD_BUG_ON(offsetof(struct task_struct, thread_node) != 0x7b8);
    BUILD_BUG_ON(offsetof(struct task_struct, real_cred) != 0x8a0);
    BUILD_BUG_ON(offsetof(struct task_struct, cred) != 0x8a8);
    BUILD_BUG_ON(offsetof(struct task_struct, comm) != 0x8b0);
    BUILD_BUG_ON(offsetof(struct task_struct, fs) != 0x8e0);
    BUILD_BUG_ON(offsetof(struct task_struct, files) != 0x8e8);
    BUILD_BUG_ON(offsetof(struct task_struct, nsproxy) != 0x8f0);
    BUILD_BUG_ON(offsetof(struct task_struct, signal) != 0x8f8);
    BUILD_BUG_ON(offsetof(struct task_struct, sighand) != 0x900);
    BUILD_BUG_ON(offsetof(struct task_struct, task_works) != 0x950);
    BUILD_BUG_ON(offsetof(struct task_struct, seccomp.mode) != 0x968);
    BUILD_BUG_ON(offsetof(struct task_struct, seccomp.filter) != 0x970);
    BUILD_BUG_ON(offsetof(struct task_struct, alloc_lock) != 0x988);
    BUILD_BUG_ON(offsetof(struct task_struct, pi_lock) != 0x98c);
    BUILD_BUG_ON(offsetof(struct task_struct, pagefault_disabled) != 0xbb8);
    BUILD_BUG_ON(sizeof(struct task_struct) != 0x1240);

    /* mm_struct, VFS, kprobes, fsnotify & SELinux */
    BUILD_BUG_ON(offsetof(struct mm_struct, pgd) != 0x40);
    BUILD_BUG_ON(offsetof(struct mm_struct, mm_users) != 0x48);
    BUILD_BUG_ON(sizeof(struct inode) != 0x2d8);
    BUILD_BUG_ON(offsetof(struct inode, i_mode) != 0x0);
    BUILD_BUG_ON(offsetof(struct inode, i_flags) != 0xc);
    BUILD_BUG_ON(offsetof(struct inode, i_sb) != 0x28);
    BUILD_BUG_ON(offsetof(struct inode, i_mapping) != 0x30);
    BUILD_BUG_ON(offsetof(struct inode, i_security) != 0x38);
    BUILD_BUG_ON(offsetof(struct inode, i_size) != 0x50);
    BUILD_BUG_ON(offsetof(struct inode, i_fsnotify_marks) != 0x2a8);
    BUILD_BUG_ON(offsetof(struct address_space, gfp_mask) != 0xc0);
    BUILD_BUG_ON(offsetof(struct address_space, private_list) != 0xc8);
    BUILD_BUG_ON(offsetof(struct address_space, wb_err) != 0xe0);
    BUILD_BUG_ON(offsetof(struct file, f_path) != 0x10);
    BUILD_BUG_ON(offsetof(struct file, f_inode) != 0x20);
    BUILD_BUG_ON(offsetof(struct file, f_op) != 0x28);
    BUILD_BUG_ON(offsetof(struct file, f_count) != 0x38);
    BUILD_BUG_ON(offsetof(struct file, f_flags) != 0x40);
    BUILD_BUG_ON(offsetof(struct file, f_mode) != 0x44);
    BUILD_BUG_ON(offsetof(struct file, f_mapping) != 0xf0);
    BUILD_BUG_ON(offsetof(struct file_operations, open) != 0x68);
    BUILD_BUG_ON(offsetof(struct file_operations, flush) != 0x70);
    BUILD_BUG_ON(offsetof(struct file_operations, fadvise) != 0xf8);
    BUILD_BUG_ON(offsetof(struct dentry, d_inode) != 0x30);
    BUILD_BUG_ON(offsetof(struct dentry, d_op) != 0x60);
    BUILD_BUG_ON(offsetof(struct dentry, d_sb) != 0x68);
    BUILD_BUG_ON(offsetof(struct vfsmount, mnt_sb) != 0x8);
    BUILD_BUG_ON(sizeof(struct super_block) != 0x6c0);
    BUILD_BUG_ON(offsetof(struct super_block, s_fs_info) != 0x450);
    BUILD_BUG_ON(offsetof(struct nsproxy, mnt_ns) != 0x18);
    BUILD_BUG_ON(offsetof(struct fs_struct, pwd) != 0x28);
    BUILD_BUG_ON(offsetof(struct kprobe, addr) != 0x28);
    BUILD_BUG_ON(offsetof(struct kprobe, symbol_name) != 0x30);
    BUILD_BUG_ON(offsetof(struct kprobe, offset) != 0x38);
    BUILD_BUG_ON(offsetof(struct fsnotify_mark, mask) != 0x0);
    BUILD_BUG_ON(offsetof(struct fsnotify_mark, group) != 0x8);
    BUILD_BUG_ON(sizeof(struct security_hook_list) != 0x28);
    BUILD_BUG_ON(offsetof(struct selinux_state, enforcing) != 0x0);
    BUILD_BUG_ON(offsetof(struct selinux_state, checkreqprot) != 0x1);
    BUILD_BUG_ON(offsetof(struct selinux_state, initialized) != 0x2);
    BUILD_BUG_ON(offsetof(struct selinux_state, avc) != 0x10);
    BUILD_BUG_ON(offsetof(struct selinux_state, ss) != 0x18);
    BUILD_BUG_ON(offsetof(struct selinux_ss, sidtab) != 0x0);
    BUILD_BUG_ON(offsetof(struct selinux_ss, policydb) != 0x8);
    BUILD_BUG_ON(offsetof(struct selinux_ss, policy_rwlock) != 0x1f8);
    BUILD_BUG_ON(offsetof(struct selinux_ss, latest_granting) != 0x200);
    BUILD_BUG_ON(offsetof(struct policydb, len) != 0x1d8);
    BUILD_BUG_ON(offsetof(struct pt_regs, orig_x0) != 0x110);
    BUILD_BUG_ON(offsetof(struct pt_regs, syscallno) != 0x118);
    BUILD_BUG_ON(sizeof(struct pt_regs) != 0x140);
    BUILD_BUG_ON(THREAD_SIZE != 0x4000);
    BUILD_BUG_ON(offsetof(struct signal_struct, thread_head) != 0x10);
    BUILD_BUG_ON(offsetof(struct sighand_struct, siglock) != 0x808);
    BUILD_BUG_ON(TIF_SECCOMP != 11);
    BUILD_BUG_ON(__NR_syscalls > 0x1ba);
}
#endif
