#!/usr/bin/env python3
"""
Align ksrc headers (HuberyBrook/kernel_xiaomi_sm8250_mod) with the exact
running kernel ABI extracted from boot.img (4.19.325-perf-gc22fd1a13cba):

1. include/linux/sched.h:
   boot.img backports CONFIG_TASKS_TRACE_RCU (+32 bytes right after
   CONFIG_TASKS_RCU and immediately before struct sched_info sched_info).
   Inserting these 32 bytes aligns every task_struct field from sched_info
   (0x5d8) and tasks (0x5f8) through pagefault_disabled (0xbb8) to 0 delta.

2. security/selinux/include/security.h:
   boot.img backports upstream 5.x SELinux where `bool disabled;` in
   struct selinux_state is guarded by #ifdef CONFIG_SECURITY_SELINUX_DISABLE.
   Since CONFIG_SECURITY_SELINUX_DISABLE is not set in device.config, this
   aligns enforcing (0x0), checkreqprot (0x1), initialized (0x2), avc (0x10),
   and ss (0x18) to 0 delta.

3. include/linux/fs.h:
   boot.img's struct address_space has +56 bytes between private_lock (+0x88)
   and private_list (+0xc8), placing gfp_mask at +0xc0, private_list at +0xc8,
   private_data at +0xd8, wb_err at +0xe0, and aligning inode->i_fsnotify_marks
   to 0x2a8 and sizeof(struct inode) to 0x2d8.
"""
from pathlib import Path
import sys


def patch_sched_h() -> None:
    p = Path("ksrc/include/linux/sched.h")
    s = p.read_text()
    if "trc_reader_nesting" in s:
        print("sched.h already has CONFIG_TASKS_TRACE_RCU fields")
        return

    anchor = "#endif /* #ifdef CONFIG_TASKS_RCU */\n\n\tstruct sched_info\t\tsched_info;"
    replacement = (
        "#endif /* #ifdef CONFIG_TASKS_RCU */\n"
        "\n"
        "\t/* Backported CONFIG_TASKS_TRACE_RCU in boot.img (+32 bytes) */\n"
        "\tint\t\t\t\ttrc_reader_nesting;\n"
        "\tint\t\t\t\ttrc_ipi_to_cpu;\n"
        "\tunion rcu_special\t\ttrc_reader_special;\n"
        "\tbool\t\t\t\ttrc_reader_checked;\n"
        "\tstruct list_head\t\ttrc_holdout_list;\n"
        "\n"
        "\tstruct sched_info\t\tsched_info;"
    )
    if anchor not in s:
        sys.exit("ERROR: Could not find CONFIG_TASKS_RCU / sched_info anchor in ksrc/include/linux/sched.h")
    p.write_text(s.replace(anchor, replacement, 1))
    print("Patched ksrc/include/linux/sched.h (+32 bytes CONFIG_TASKS_TRACE_RCU)")


def patch_selinux_security_h() -> None:
    p = Path("ksrc/security/selinux/include/security.h")
    s = p.read_text()
    if "#ifdef CONFIG_SECURITY_SELINUX_DISABLE\n\tbool disabled;\n#endif" in s:
        print("security.h already guards selinux_state.disabled")
        return

    anchor = "struct selinux_state {\n\tbool disabled;\n#ifdef CONFIG_SECURITY_SELINUX_DEVELOP"
    replacement = (
        "struct selinux_state {\n"
        "#ifdef CONFIG_SECURITY_SELINUX_DISABLE\n"
        "\tbool disabled;\n"
        "#endif\n"
        "#ifdef CONFIG_SECURITY_SELINUX_DEVELOP"
    )
    if anchor not in s:
        sys.exit("ERROR: Could not find struct selinux_state anchor in ksrc/security/selinux/include/security.h")
    p.write_text(s.replace(anchor, replacement, 1))
    print("Patched ksrc/security/selinux/include/security.h (guard selinux_state.disabled)")


def patch_fs_h() -> None:
    p = Path("ksrc/include/linux/fs.h")
    s = p.read_text()
    if "__bootimg_as_pad" in s:
        print("fs.h already has struct address_space +56B boot.img alignment")
        return

    anchor = (
        "\tspinlock_t\t\tprivate_lock;\t/* for use by the address_space */\n"
        "\tgfp_t\t\t\tgfp_mask;\t/* implicit gfp mask for allocations */"
    )
    replacement = (
        "\tspinlock_t\t\tprivate_lock;\t/* for use by the address_space */\n"
        "\t/* Vendor/backport fields in boot.img between private_lock (+0x88) and gfp_mask (+0xc0) */\n"
        "\tu32\t\t\t__bootimg_as_pad0;\n"
        "\tu64\t\t\t__bootimg_as_pad[6];\n"
        "\tgfp_t\t\t\tgfp_mask;\t/* implicit gfp mask for allocations */"
    )
    if anchor not in s:
        sys.exit("ERROR: Could not find struct address_space private_lock/gfp_mask anchor in ksrc/include/linux/fs.h")
    p.write_text(s.replace(anchor, replacement, 1))
    print("Patched ksrc/include/linux/fs.h (align struct address_space +56B -> inode=0x2d8, i_fsnotify_marks=0x2a8)")


if __name__ == "__main__":
    patch_sched_h()
    patch_selinux_security_h()
    patch_fs_h()
