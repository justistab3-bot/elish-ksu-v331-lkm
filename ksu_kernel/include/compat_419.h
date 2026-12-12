#ifndef __KSU_COMPAT_419_H
#define __KSU_COMPAT_419_H

#include <linux/version.h>
#include <linux/types.h>
#include <linux/uaccess.h>
#include <linux/task_work.h>

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#endif

#ifndef fallthrough
#if defined(__has_attribute) && __has_attribute(__fallthrough__)
#define fallthrough __attribute__((__fallthrough__))
#else
#define fallthrough do {} while (0)
#endif
#endif

/*
 * This device's 4.19.325-perf-gc22fd1a13cba kernel ALREADY has
 * copy_to_kernel_nofault, copy_from_user_nofault, copy_to_user_nofault, and
 * strncpy_from_user_nofault compiled into vmlinux (verified in kallsyms).
 * Declare them if the header tree lacks prototypes; ksuinit resolves them
 * via /proc/kallsyms at load time.
 */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
extern long copy_to_kernel_nofault(void *dst, const void *src, size_t size);
extern long copy_from_user_nofault(void *dst, const void __user *src, size_t size);
extern long copy_to_user_nofault(void __user *dst, const void *src, size_t size);
extern long strncpy_from_user_nofault(char *dst, const void __user *unsafe_addr, long count);
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
struct inode;
struct qstr;
extern int security_inode_init_security_anon(struct inode *inode,
					     const struct qstr *name,
					     const struct inode *context_inode);
#endif

#ifndef untagged_addr
#ifdef __aarch64__
#define untagged_addr(addr)                                                    \
	({                                                                     \
		u64 __addr = (__force u64)(addr);                              \
		__addr &= __untagged_addr(__addr);                             \
		(__force __typeof__(addr))__addr;                              \
	})
#ifndef __untagged_addr
#undef untagged_addr
#define untagged_addr(addr)                                                    \
	({                                                                     \
		u64 __addr = (u64)(addr);                                      \
		(typeof(addr))(((__s64)(__addr << 8)) >> 8);                   \
	})
#endif
#else
#define untagged_addr(addr) (addr)
#endif
#endif

#endif /* __KSU_COMPAT_419_H */
