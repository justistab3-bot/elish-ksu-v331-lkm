#include <linux/init.h>
#include "selinux_hide.h"
#include "klog.h" // IWYU pragma: keep

/*
 * Linux 4.19 uses selinux_state.ss->policydb (rwlock) instead of Linux 5.10+
 * RCU struct selinux_policy, so upstream selinux_hide backup-policy dup is
 * not available. Leave KSU_FEATURE_SELINUX_HIDE unregistered so Manager
 * reports it cleanly as unsupported instead of failing with -ENOSYS (-38).
 */
void ksu_selinux_hide_handle_second_stage(void) {}
void ksu_selinux_hide_handle_post_fs_data(void) {}
void ksu_selinux_hide_drop_backup_if_unused(void) {}

void __init ksu_selinux_hide_init(void)
{
    pr_info("selinux_hide: disabled on Linux 4.19 LKM (no RCU selinux_policy)\n");
}

void __exit ksu_selinux_hide_exit(void) {}
