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
#include <linux/kbuild.h>
#include <asm/ptrace.h>
#include <asm/thread_info.h>
#include <asm/unistd.h>
#include "security.h"
#include "ss/services.h"
#include "ss/policydb.h"

void abi_probe_emit(void)
{
    DEFINE(MOD_STATE, offsetof(struct module, state));
    DEFINE(MOD_NAME, offsetof(struct module, name));
    DEFINE(MOD_MKOBJ_KOBJ, offsetof(struct module, mkobj.kobj));
    DEFINE(MOD_MKOBJ_MOD, offsetof(struct module, mkobj.mod));
    DEFINE(MOD_INIT, offsetof(struct module, init));
    DEFINE(MOD_INIT_BASE, offsetof(struct module, init_layout.base));
    DEFINE(MOD_SIZE, sizeof(struct module));

    DEFINE(CRED_EUID, offsetof(struct cred, euid));
    DEFINE(CRED_EGID, offsetof(struct cred, egid));
    DEFINE(CRED_FSUID, offsetof(struct cred, fsuid));
    DEFINE(CRED_FSGID, offsetof(struct cred, fsgid));
    DEFINE(CRED_SECURITY, offsetof(struct cred, security));
    DEFINE(CRED_USER, offsetof(struct cred, user));
    DEFINE(CRED_GROUP_INFO, offsetof(struct cred, group_info));
    DEFINE(CRED_NON_RCU, offsetof(struct cred, non_rcu));
    DEFINE(CRED_SIZE, sizeof(struct cred));

    DEFINE(TASK_TI_FLAGS, offsetof(struct task_struct, thread_info.flags));
    DEFINE(TASK_TI_ADDR_LIMIT, offsetof(struct task_struct, thread_info.addr_limit));
    DEFINE(TASK_STACK, offsetof(struct task_struct, stack));
    DEFINE(TASK_FLAGS, offsetof(struct task_struct, flags));
    DEFINE(TASK_CPU, offsetof(struct task_struct, cpu));
    DEFINE(TASK_ON_RQ, offsetof(struct task_struct, on_rq));
    DEFINE(TASK_STATIC_PRIO, offsetof(struct task_struct, static_prio));
    DEFINE(TASK_SE, offsetof(struct task_struct, se));
    DEFINE(TASK_RT, offsetof(struct task_struct, rt));
    DEFINE(TASK_DL, offsetof(struct task_struct, dl));
    DEFINE(TASK_POLICY, offsetof(struct task_struct, policy));
    DEFINE(TASK_NR_CPUS_ALLOWED, offsetof(struct task_struct, nr_cpus_allowed));
    DEFINE(TASK_CPUS_ALLOWED, offsetof(struct task_struct, cpus_allowed));
    DEFINE(TASK_RCU_NESTING, offsetof(struct task_struct, rcu_read_lock_nesting));
    DEFINE(TASK_SCHED_INFO, offsetof(struct task_struct, sched_info));
    DEFINE(TASK_TASKS, offsetof(struct task_struct, tasks));
    DEFINE(TASK_MM, offsetof(struct task_struct, mm));
    DEFINE(TASK_THREAD_PID, offsetof(struct task_struct, thread_pid));
    DEFINE(TASK_THREAD_NODE, offsetof(struct task_struct, thread_node));
    DEFINE(TASK_REAL_CRED, offsetof(struct task_struct, real_cred));
    DEFINE(TASK_CRED, offsetof(struct task_struct, cred));
    DEFINE(TASK_COMM, offsetof(struct task_struct, comm));
    DEFINE(TASK_FS, offsetof(struct task_struct, fs));
    DEFINE(TASK_FILES, offsetof(struct task_struct, files));
    DEFINE(TASK_NSPROXY, offsetof(struct task_struct, nsproxy));
    DEFINE(TASK_SIGNAL, offsetof(struct task_struct, signal));
    DEFINE(TASK_SIGHAND, offsetof(struct task_struct, sighand));
    DEFINE(TASK_WORKS, offsetof(struct task_struct, task_works));
    DEFINE(TASK_SECCOMP_MODE, offsetof(struct task_struct, seccomp.mode));
    DEFINE(TASK_SECCOMP_FILTER, offsetof(struct task_struct, seccomp.filter));
    DEFINE(TASK_ALLOC_LOCK, offsetof(struct task_struct, alloc_lock));
    DEFINE(TASK_PI_LOCK, offsetof(struct task_struct, pi_lock));
    DEFINE(TASK_PAGEFAULT_DIS, offsetof(struct task_struct, pagefault_disabled));
    DEFINE(TASK_SIZE_BYTES, sizeof(struct task_struct));

    DEFINE(INODE_SIZE, sizeof(struct inode));
    DEFINE(INODE_I_MODE, offsetof(struct inode, i_mode));
    DEFINE(INODE_I_FLAGS, offsetof(struct inode, i_flags));
    DEFINE(INODE_I_SB, offsetof(struct inode, i_sb));
    DEFINE(INODE_I_MAPPING, offsetof(struct inode, i_mapping));
    DEFINE(INODE_I_SECURITY, offsetof(struct inode, i_security));
    DEFINE(INODE_I_SIZE, offsetof(struct inode, i_size));
    DEFINE(INODE_I_FSNOTIFY_MARKS, offsetof(struct inode, i_fsnotify_marks));
    DEFINE(AS_GFP_MASK, offsetof(struct address_space, gfp_mask));
    DEFINE(AS_PRIVATE_LIST, offsetof(struct address_space, private_list));
    DEFINE(AS_WB_ERR, offsetof(struct address_space, wb_err));
    DEFINE(MM_PGD, offsetof(struct mm_struct, pgd));
    DEFINE(MM_USERS, offsetof(struct mm_struct, mm_users));
    DEFINE(FILE_F_PATH, offsetof(struct file, f_path));
    DEFINE(FILE_F_INODE, offsetof(struct file, f_inode));
    DEFINE(FILE_F_OP, offsetof(struct file, f_op));
    DEFINE(FILE_F_COUNT, offsetof(struct file, f_count));
    DEFINE(FILE_F_FLAGS, offsetof(struct file, f_flags));
    DEFINE(FILE_F_MODE, offsetof(struct file, f_mode));
    DEFINE(FILE_F_MAPPING, offsetof(struct file, f_mapping));
    DEFINE(FOPS_OPEN, offsetof(struct file_operations, open));
    DEFINE(FOPS_FLUSH, offsetof(struct file_operations, flush));
    DEFINE(FOPS_FADVISE, offsetof(struct file_operations, fadvise));
    DEFINE(DENTRY_D_INODE, offsetof(struct dentry, d_inode));
    DEFINE(DENTRY_D_OP, offsetof(struct dentry, d_op));
    DEFINE(DENTRY_D_SB, offsetof(struct dentry, d_sb));
    DEFINE(VFSMOUNT_MNT_SB, offsetof(struct vfsmount, mnt_sb));
    DEFINE(SB_SIZE, sizeof(struct super_block));
    DEFINE(SB_S_FS_INFO, offsetof(struct super_block, s_fs_info));
    DEFINE(NSPROXY_MNT_NS, offsetof(struct nsproxy, mnt_ns));
    DEFINE(FS_STRUCT_PWD, offsetof(struct fs_struct, pwd));
    DEFINE(KPROBE_ADDR, offsetof(struct kprobe, addr));
    DEFINE(KPROBE_SYMBOL_NAME, offsetof(struct kprobe, symbol_name));
    DEFINE(KPROBE_OFFSET, offsetof(struct kprobe, offset));
    DEFINE(FSNOTIFY_MARK_MASK, offsetof(struct fsnotify_mark, mask));
    DEFINE(FSNOTIFY_MARK_GROUP, offsetof(struct fsnotify_mark, group));
    DEFINE(SEC_HOOK_LIST_SZ, sizeof(struct security_hook_list));

    DEFINE(SE_ENFORCING, offsetof(struct selinux_state, enforcing));
    DEFINE(SE_CHECKREQPROT, offsetof(struct selinux_state, checkreqprot));
    DEFINE(SE_INITIALIZED, offsetof(struct selinux_state, initialized));
    DEFINE(SE_AVC, offsetof(struct selinux_state, avc));
    DEFINE(SE_SS, offsetof(struct selinux_state, ss));
    DEFINE(SE_STATE_SZ, sizeof(struct selinux_state));
    DEFINE(SS_SIDTAB, offsetof(struct selinux_ss, sidtab));
    DEFINE(SS_POLICYDB, offsetof(struct selinux_ss, policydb));
    DEFINE(SS_POLICY_RWLOCK, offsetof(struct selinux_ss, policy_rwlock));
    DEFINE(SS_LATEST_GRANTING, offsetof(struct selinux_ss, latest_granting));
    DEFINE(SS_STATUS_PAGE, offsetof(struct selinux_ss, status_page));
    DEFINE(SS_STATUS_LOCK, offsetof(struct selinux_ss, status_lock));
    DEFINE(POLICYDB_LEN, offsetof(struct policydb, len));

    DEFINE(PT_REGS_ORIG_X0, offsetof(struct pt_regs, orig_x0));
    DEFINE(PT_REGS_SYSCALLNO, offsetof(struct pt_regs, syscallno));
    DEFINE(PT_REGS_SIZE, sizeof(struct pt_regs));
    DEFINE(THREAD_SIZE_VAL, THREAD_SIZE);
    DEFINE(SIGNAL_THREAD_HEAD, offsetof(struct signal_struct, thread_head));
    DEFINE(SIGHAND_SIGLOCK, offsetof(struct sighand_struct, siglock));
    DEFINE(TIF_SECCOMP_VAL, TIF_SECCOMP);
    DEFINE(NR_SYSCALLS_VAL, __NR_syscalls);
}
