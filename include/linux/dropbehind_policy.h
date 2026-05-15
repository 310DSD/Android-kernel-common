/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_DROPBEHIND_POLICY_H
#define _LINUX_DROPBEHIND_POLICY_H

#include <linux/fs.h>
#include <linux/types.h>

#define DROPBEHIND_POLICY_F_FINAL_DROP		(1U << 0)

bool dropbehind_policy_has_rules(void);
void dropbehind_policy_maybe_enable(struct file *file);
void dropbehind_policy_account_drop(struct file *file, u64 bytes, bool final);
void dropbehind_read_latency_account(struct file *file, ssize_t ret,
				     size_t requested, u64 delta_ns);
void dropbehind_background_maybe_enable(struct kiocb *iocb,
					size_t copied, loff_t read_start,
					loff_t read_end);
void dropbehind_policy_account_background_drop(struct file *file, u64 bytes,
					       bool final);
void dropbehind_policy_account_background_backward(struct file *file);

/* dropbehind_policy_init is private to fs/dropbehind_policy.c. */

#endif /* _LINUX_DROPBEHIND_POLICY_H */
