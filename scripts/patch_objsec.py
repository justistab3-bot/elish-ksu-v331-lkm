#!/usr/bin/env python3
p = "ksrc/security/selinux/include/objsec.h"
s = open(p).read()
if "selinux_cred(" not in s:
    ins = """
#ifndef KSU_INJECTED_SELINUX_BLOB_COMPAT
#define KSU_INJECTED_SELINUX_BLOB_COMPAT
extern struct { int lbs_cred, lbs_file, lbs_inode, lbs_ipc, lbs_msg_msg; } selinux_blob_sizes;
static inline struct task_security_struct *selinux_cred(const struct cred *cred)
{
    if (!cred || !cred->security)
        return NULL;
    return (struct task_security_struct *)((char *)cred->security + selinux_blob_sizes.lbs_cred);
}
static inline struct inode_security_struct *selinux_inode(const struct inode *inode)
{
    if (!inode || !inode->i_security)
        return NULL;
    return (struct inode_security_struct *)((char *)inode->i_security + selinux_blob_sizes.lbs_inode);
}
#endif
"""
    idx = s.rfind("#endif")
    open(p, "w").write(s[:idx] + ins + s[idx:])
    print("Injected boot.img-matched selinux_cred/selinux_inode into objsec.h")
else:
    print("objsec.h already provides selinux_cred()")
