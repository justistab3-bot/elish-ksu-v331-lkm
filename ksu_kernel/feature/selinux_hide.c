#include <linux/init.h>
#include <linux/errno.h>
#include "selinux_hide.h"
#include "policy/feature.h"
#include "klog.h" // IWYU pragma: keep

/*
 * Linux 4.19 uses selinux_state.ss->policydb (rwlock) instead of RCU
 * selinux_state.policy. Stub selinux_hide safely as disabled (-ENOSYS on enable)
 * so Manager v3.3.1 feature negotiation works cleanly without 5.10+ policy dup.
 */
static int selinux_hide_feature_get(u64 *value)
{
    *value = 0;
    return 0;
}

static int selinux_hide_feature_set(u64 value)
{
    if (value) {
        pr_warn("selinux_hide: unsupported on 4.19 LKM\n");
        return -ENOSYS;
    }
    return 0;
}

static const struct ksu_feature_handler selinux_hide_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = selinux_hide_feature_get,
    .set_handler = selinux_hide_feature_set,
};

void ksu_selinux_hide_handle_second_stage(void) {}
void ksu_selinux_hide_handle_post_fs_data(void) {}
void ksu_selinux_hide_drop_backup_if_unused(void) {}

void __init ksu_selinux_hide_init(void)
{
    if (ksu_register_feature_handler(&selinux_hide_handler)) {
        pr_err("Failed to register selinux_hide feature handler\n");
    }
}

void __exit ksu_selinux_hide_exit(void)
{
    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
}
