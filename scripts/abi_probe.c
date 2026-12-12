#include <linux/module.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/seccomp.h>
#include <linux/lsm_hooks.h>
#include <linux/kbuild.h>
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
    DEFINE(CRED_GROUP_INFO, offsetof(struct cred, group_info));
    DEFINE(CRED_NON_RCU, offsetof(struct cred, non_rcu));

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

    DEFINE(INODE_I_SECURITY, offsetof(struct inode, i_security));
    DEFINE(FILE_F_OP, offsetof(struct file, f_op));
    DEFINE(FILE_F_COUNT, offsetof(struct file, f_count));
    DEFINE(FILE_F_FLAGS, offsetof(struct file, f_flags));
    DEFINE(FILE_F_MODE, offsetof(struct file, f_mode));
    DEFINE(FOPS_OPEN, offsetof(struct file_operations, open));
    DEFINE(FOPS_FLUSH, offsetof(struct file_operations, flush));
    DEFINE(FOPS_FADVISE, offsetof(struct file_operations, fadvise));
    DEFINE(DENTRY_D_OP, offsetof(struct dentry, d_op));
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
    DEFINE(SS_STATUS_PAGE, offsetof(struct selinux_ss, status_page));
    DEFINE(SS_STATUS_LOCK, offsetof(struct selinux_ss, status_lock));
    DEFINE(POLICYDB_LEN, offsetof(struct policydb, len));
}
