// SPDX-License-Identifier: GPL-2.0
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/debugfs.h>
#include <linux/dropbehind_policy.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/uaccess.h>
#include <linux/uidgid.h>

#define DROPBEHIND_POLICY_MAX_RULES 64
#define DROPBEHIND_POLICY_MAX_PATH 512
#define DROPBEHIND_POLICY_DEFAULT_KEEP_TAIL (128U * 1024U)
#define DROPBEHIND_POLICY_DEFAULT_BATCH_BYTES (256U * 1024U)
#define DROPBEHIND_LAT_BUCKETS 20
#define DROPBEHIND_SIZE_BUCKETS 16
#define DROPBEHIND_LAT_CLASS_COUNT 4
#define DROPBEHIND_LAT_MAX_WATCH 64
#define DROPBEHIND_BACKGROUND_MAX_UIDS 128
#define DROPBEHIND_BACKGROUND_DEFAULT_KEEP_TAIL (64U * 1024U)
#define DROPBEHIND_BACKGROUND_DEFAULT_BATCH_BYTES (128U * 1024U)

enum dropbehind_uid_state {
	DROPBEHIND_UID_STATE_UNKNOWN = 0,
	DROPBEHIND_UID_STATE_FOREGROUND = 1,
	DROPBEHIND_UID_STATE_BACKGROUND = 2,
	DROPBEHIND_UID_STATE_EXEMPT = 3,
};

enum dropbehind_background_mode {
	DROPBEHIND_BACKGROUND_MODE_DISABLED = 0,
	DROPBEHIND_BACKGROUND_MODE_OBSERVE = 1,
	DROPBEHIND_BACKGROUND_MODE_ACTIVE = 2,
};

struct dropbehind_policy_rule {
	u32 id;
	kuid_t uid;
	u64 min_size;
	u64 max_size;
	u32 keep_tail;
	u32 batch_bytes;
	u32 flags;
	atomic64_t open_matches;
	atomic64_t enabled;
	atomic64_t drop_bytes;
	atomic64_t final_drop_bytes;
	char path[DROPBEHIND_POLICY_MAX_PATH];
};

struct dropbehind_latency_bucket_set {
	atomic64_t reads;
	atomic64_t bytes;
	atomic64_t errors;
	atomic64_t slow_reads;
	atomic64_t max_us;
	atomic64_t latency_buckets[DROPBEHIND_LAT_BUCKETS];
	atomic64_t size_buckets[DROPBEHIND_SIZE_BUCKETS];
};

struct dropbehind_latency_watch {
	kuid_t uid;
	enum dropbehind_uid_state state;
	bool used;
	struct dropbehind_latency_bucket_set stats;
};

struct dropbehind_background_uid {
	kuid_t uid;
	enum dropbehind_uid_state state;
	u32 keep_tail;
	u32 batch_bytes;
	u32 flags;
	atomic64_t observed_reads;
	atomic64_t observed_bytes;
	atomic64_t active_enables;
	atomic64_t active_read_bytes;
	atomic64_t drop_bytes;
	atomic64_t final_drop_bytes;
	atomic64_t skipped_nonreg;
	atomic64_t skipped_write;
	atomic64_t skipped_unsupported;
	atomic64_t skipped_dax;
	atomic64_t skipped_disabled;
	atomic64_t skipped_observe;
	atomic64_t skipped_exact;
	atomic64_t disabled_by_backward;
	bool used;
};

static DEFINE_MUTEX(dropbehind_policy_lock);
static struct dropbehind_policy_rule dropbehind_rules[DROPBEHIND_POLICY_MAX_RULES];
static u32 dropbehind_rule_count;
static struct dentry *dropbehind_policy_dir;

static bool dropbehind_latency_enabled;
static u32 dropbehind_latency_threshold_us = 20000;
static DEFINE_MUTEX(dropbehind_latency_lock);
static struct dropbehind_latency_bucket_set dropbehind_latency_global;
static struct dropbehind_latency_bucket_set dropbehind_latency_class[DROPBEHIND_LAT_CLASS_COUNT];
static struct dropbehind_latency_watch dropbehind_latency_watch[DROPBEHIND_LAT_MAX_WATCH];

static DEFINE_MUTEX(dropbehind_background_lock);
static enum dropbehind_background_mode dropbehind_background_mode;
static struct dropbehind_background_uid dropbehind_background_uids[DROPBEHIND_BACKGROUND_MAX_UIDS];
static u32 dropbehind_background_uid_count;

bool dropbehind_policy_has_rules(void)
{
	return READ_ONCE(dropbehind_rule_count) != 0;
}

static void dropbehind_policy_clear_locked(void)
{
	memset(dropbehind_rules, 0, sizeof(dropbehind_rules));
	WRITE_ONCE(dropbehind_rule_count, 0);
}

static bool __maybe_unused
dropbehind_policy_path_matches(const char *path,
			       const struct dropbehind_policy_rule *rule)
{
	return strcmp(path, rule->path) == 0;
}

static const char *dropbehind_uid_state_name(enum dropbehind_uid_state state)
{
	switch (state) {
	case DROPBEHIND_UID_STATE_FOREGROUND:
		return "foreground";
	case DROPBEHIND_UID_STATE_BACKGROUND:
		return "background";
	case DROPBEHIND_UID_STATE_EXEMPT:
		return "exempt";
	case DROPBEHIND_UID_STATE_UNKNOWN:
	default:
		return "unknown";
	}
}

static enum dropbehind_uid_state dropbehind_parse_uid_state(const char *value)
{
	if (!strcmp(value, "foreground") || !strcmp(value, "fg"))
		return DROPBEHIND_UID_STATE_FOREGROUND;
	if (!strcmp(value, "background") || !strcmp(value, "bg"))
		return DROPBEHIND_UID_STATE_BACKGROUND;
	if (!strcmp(value, "exempt"))
		return DROPBEHIND_UID_STATE_EXEMPT;
	return DROPBEHIND_UID_STATE_UNKNOWN;
}

static const char *dropbehind_background_mode_name(enum dropbehind_background_mode mode)
{
	switch (mode) {
	case DROPBEHIND_BACKGROUND_MODE_OBSERVE:
		return "observe";
	case DROPBEHIND_BACKGROUND_MODE_ACTIVE:
		return "active";
	case DROPBEHIND_BACKGROUND_MODE_DISABLED:
	default:
		return "disabled";
	}
}

static u32 dropbehind_parse_flags(const char *value)
{
	unsigned long parsed;

	if (!strcmp(value, "final_drop"))
		return DROPBEHIND_POLICY_F_FINAL_DROP;
	if (!kstrtoul(value, 0, &parsed))
		return (u32)parsed;
	return 0;
}

static int dropbehind_latency_bucket(u64 usec)
{
	int bucket = 0;
	u64 limit = 4;

	while (bucket < DROPBEHIND_LAT_BUCKETS - 1 && usec >= limit) {
		limit <<= 1;
		bucket++;
	}
	return bucket;
}

static int dropbehind_size_bucket(size_t bytes)
{
	int bucket = 0;
	size_t limit = 512;

	while (bucket < DROPBEHIND_SIZE_BUCKETS - 1 && bytes >= limit) {
		limit <<= 1;
		bucket++;
	}
	return bucket;
}

static void dropbehind_atomic64_update_max(atomic64_t *max, s64 value)
{
	s64 old = atomic64_read(max);

	while (value > old && !atomic64_try_cmpxchg(max, &old, value))
		;
}

static void dropbehind_latency_clear_set(struct dropbehind_latency_bucket_set *set)
{
	memset(set, 0, sizeof(*set));
}

static void dropbehind_latency_account_set(struct dropbehind_latency_bucket_set *set,
					   ssize_t ret, size_t requested,
					   u64 delta_us)
{
	size_t bytes = ret > 0 ? (size_t)ret : 0;

	if (ret < 0)
		atomic64_inc(&set->errors);
	else
		atomic64_inc(&set->reads);
	atomic64_add(bytes, &set->bytes);
	if (delta_us >= dropbehind_latency_threshold_us)
		atomic64_inc(&set->slow_reads);
	dropbehind_atomic64_update_max(&set->max_us, delta_us);
	atomic64_inc(&set->latency_buckets[dropbehind_latency_bucket(delta_us)]);
	atomic64_inc(&set->size_buckets[dropbehind_size_bucket(bytes ? bytes : requested)]);
}

static struct dropbehind_latency_watch *
dropbehind_latency_find_watch_locked(kuid_t uid)
{
	u32 i;

	for (i = 0; i < DROPBEHIND_LAT_MAX_WATCH; i++) {
		if (dropbehind_latency_watch[i].used &&
		    uid_eq(dropbehind_latency_watch[i].uid, uid))
			return &dropbehind_latency_watch[i];
	}
	return NULL;
}

static struct dropbehind_latency_watch *
dropbehind_latency_find_watch(kuid_t uid)
{
	u32 i;

	for (i = 0; i < DROPBEHIND_LAT_MAX_WATCH; i++) {
		if (READ_ONCE(dropbehind_latency_watch[i].used) &&
		    uid_eq(READ_ONCE(dropbehind_latency_watch[i].uid), uid))
			return &dropbehind_latency_watch[i];
	}
	return NULL;
}

static int dropbehind_latency_watch_locked(kuid_t uid,
					   enum dropbehind_uid_state state)
{
	struct dropbehind_latency_watch *watch;
	u32 i;

	watch = dropbehind_latency_find_watch_locked(uid);
	if (watch) {
		watch->state = state;
		return 0;
	}

	for (i = 0; i < DROPBEHIND_LAT_MAX_WATCH; i++) {
		if (!dropbehind_latency_watch[i].used) {
			dropbehind_latency_watch[i].used = true;
			dropbehind_latency_watch[i].uid = uid;
			dropbehind_latency_watch[i].state = state;
			dropbehind_latency_clear_set(&dropbehind_latency_watch[i].stats);
			return 0;
		}
	}
	return -E2BIG;
}

static struct dropbehind_background_uid *
dropbehind_background_find(kuid_t uid)
{
	u32 i;

	for (i = 0; i < DROPBEHIND_BACKGROUND_MAX_UIDS; i++) {
		if (READ_ONCE(dropbehind_background_uids[i].used) &&
		    uid_eq(READ_ONCE(dropbehind_background_uids[i].uid), uid))
			return &dropbehind_background_uids[i];
	}
	return NULL;
}

static void dropbehind_latency_unwatch_locked(kuid_t uid)
{
	struct dropbehind_latency_watch *watch;

	watch = dropbehind_latency_find_watch_locked(uid);
	if (watch)
		memset(watch, 0, sizeof(*watch));
}

static void dropbehind_latency_clear_watch_locked(void)
{
	memset(dropbehind_latency_watch, 0, sizeof(dropbehind_latency_watch));
}

static void dropbehind_latency_clear_counters_locked(void)
{
	dropbehind_latency_clear_set(&dropbehind_latency_global);
	memset(dropbehind_latency_class, 0, sizeof(dropbehind_latency_class));
	for (u32 i = 0; i < DROPBEHIND_LAT_MAX_WATCH; i++) {
		if (dropbehind_latency_watch[i].used)
			dropbehind_latency_clear_set(&dropbehind_latency_watch[i].stats);
	}
}

void dropbehind_read_latency_account(struct file *file, ssize_t ret,
				     size_t requested, u64 delta_ns)
{
	struct dropbehind_latency_watch *watch;
	enum dropbehind_uid_state state = DROPBEHIND_UID_STATE_UNKNOWN;
	kuid_t uid = current_uid();
	u64 delta_us;

	if (!READ_ONCE(dropbehind_latency_enabled))
		return;

	delta_us = div_u64(delta_ns, 1000);
	watch = dropbehind_latency_find_watch(uid);
	if (watch)
		state = READ_ONCE(watch->state);
	dropbehind_latency_account_set(&dropbehind_latency_global, ret,
				       requested, delta_us);
	dropbehind_latency_account_set(&dropbehind_latency_class[state], ret,
				       requested, delta_us);
	if (watch)
		dropbehind_latency_account_set(&watch->stats, ret, requested,
					       delta_us);
}

static void dropbehind_latency_show_set(struct seq_file *m, const char *prefix,
					struct dropbehind_latency_bucket_set *set)
{
	u32 i;

	seq_printf(m,
		   "%s reads=%lld bytes=%lld errors=%lld slow_reads=%lld max_us=%lld\n",
		   prefix, atomic64_read(&set->reads),
		   atomic64_read(&set->bytes), atomic64_read(&set->errors),
		   atomic64_read(&set->slow_reads), atomic64_read(&set->max_us));
	seq_printf(m, "%s latency_buckets", prefix);
	for (i = 0; i < DROPBEHIND_LAT_BUCKETS; i++)
		seq_printf(m, " b%u=%lld", i,
			   atomic64_read(&set->latency_buckets[i]));
	seq_putc(m, '\n');
	seq_printf(m, "%s size_buckets", prefix);
	for (i = 0; i < DROPBEHIND_SIZE_BUCKETS; i++)
		seq_printf(m, " b%u=%lld", i,
			   atomic64_read(&set->size_buckets[i]));
	seq_putc(m, '\n');
}

static int dropbehind_read_latency_show(struct seq_file *m, void *v)
{
	u32 i;
	char prefix[80];

	mutex_lock(&dropbehind_latency_lock);
	seq_printf(m, "enabled=%u threshold_us=%u\n",
		   dropbehind_latency_enabled ? 1 : 0,
		   dropbehind_latency_threshold_us);
	dropbehind_latency_show_set(m, "global", &dropbehind_latency_global);
	for (i = 0; i < DROPBEHIND_LAT_CLASS_COUNT; i++) {
		snprintf(prefix, sizeof(prefix), "class=%s",
			 dropbehind_uid_state_name(i));
		dropbehind_latency_show_set(m, prefix,
					    &dropbehind_latency_class[i]);
	}
	for (i = 0; i < DROPBEHIND_LAT_MAX_WATCH; i++) {
		if (!dropbehind_latency_watch[i].used)
			continue;
		snprintf(prefix, sizeof(prefix), "watch uid=%u state=%s",
			 __kuid_val(dropbehind_latency_watch[i].uid),
			 dropbehind_uid_state_name(dropbehind_latency_watch[i].state));
		dropbehind_latency_show_set(m, prefix,
					    &dropbehind_latency_watch[i].stats);
	}
	mutex_unlock(&dropbehind_latency_lock);
	return 0;
}

static ssize_t dropbehind_read_latency_write(struct file *file,
					     const char __user *ubuf,
					     size_t len, loff_t *ppos)
{
	char *buf, state[32];
	unsigned int uid;
	unsigned long value;
	int ret = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!len || len > PAGE_SIZE)
		return -EINVAL;

	buf = memdup_user_nul(ubuf, len);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	strim(buf);

	mutex_lock(&dropbehind_latency_lock);
	if (!strcmp(buf, "enable")) {
		WRITE_ONCE(dropbehind_latency_enabled, true);
	} else if (!strcmp(buf, "disable")) {
		WRITE_ONCE(dropbehind_latency_enabled, false);
	} else if (!strcmp(buf, "clear")) {
		dropbehind_latency_clear_counters_locked();
	} else if (!strcmp(buf, "clear_watch")) {
		dropbehind_latency_clear_watch_locked();
	} else if (sscanf(buf, "threshold_us=%lu", &value) == 1) {
		dropbehind_latency_threshold_us = (u32)value;
	} else if (sscanf(buf, "watch uid=%u state=%31s", &uid, state) == 2) {
		ret = dropbehind_latency_watch_locked(KUIDT_INIT(uid),
				dropbehind_parse_uid_state(state));
	} else if (sscanf(buf, "unwatch uid=%u", &uid) == 1) {
		dropbehind_latency_unwatch_locked(KUIDT_INIT(uid));
	} else {
		ret = -EINVAL;
	}
	mutex_unlock(&dropbehind_latency_lock);

	kfree(buf);
	return ret ? ret : len;
}

static int dropbehind_read_latency_open(struct inode *inode, struct file *file)
{
	return single_open(file, dropbehind_read_latency_show, NULL);
}

static const struct file_operations dropbehind_read_latency_fops = {
	.open = dropbehind_read_latency_open,
	.read = seq_read,
	.write = dropbehind_read_latency_write,
	.llseek = seq_lseek,
	.release = single_release,
};

static void dropbehind_background_clear_locked(void)
{
	memset(dropbehind_background_uids, 0, sizeof(dropbehind_background_uids));
	dropbehind_background_uid_count = 0;
	dropbehind_background_mode = DROPBEHIND_BACKGROUND_MODE_DISABLED;
}

static int dropbehind_background_parse_line(char *line,
					    struct dropbehind_background_uid *entry)
{
	unsigned int uid;
	unsigned int keep_tail = DROPBEHIND_BACKGROUND_DEFAULT_KEEP_TAIL;
	unsigned int batch_bytes = DROPBEHIND_BACKGROUND_DEFAULT_BATCH_BYTES;
	char state[32];
	char flags[32] = "final_drop";
	int matched;

	matched = sscanf(line,
			 "uid=%u state=%31s keep_tail=%u batch_bytes=%u flags=%31s",
			 &uid, state, &keep_tail, &batch_bytes, flags);
	if (matched < 2)
		return -EINVAL;
	if (keep_tail == 0 || batch_bytes == 0)
		return -EINVAL;

	memset(entry, 0, sizeof(*entry));
	entry->uid = KUIDT_INIT(uid);
	entry->state = dropbehind_parse_uid_state(state);
	entry->keep_tail = keep_tail;
	entry->batch_bytes = batch_bytes;
	entry->flags = dropbehind_parse_flags(flags);
	entry->used = true;
	return 0;
}

static ssize_t dropbehind_background_uids_write(struct file *file,
						const char __user *ubuf,
						size_t len, loff_t *ppos)
{
	struct dropbehind_background_uid *parsed = NULL;
	char *buf, *line, *cursor;
	u32 count = 0;
	int ret = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!len || len > PAGE_SIZE)
		return -EINVAL;

	buf = memdup_user_nul(ubuf, len);
	if (IS_ERR(buf))
		return PTR_ERR(buf);
	strim(buf);

	if (!strcmp(buf, "clear")) {
		mutex_lock(&dropbehind_background_lock);
		dropbehind_background_clear_locked();
		mutex_unlock(&dropbehind_background_lock);
		goto out;
	}
	if (!strcmp(buf, "enable") || !strcmp(buf, "observe")) {
		mutex_lock(&dropbehind_background_lock);
		dropbehind_background_mode = DROPBEHIND_BACKGROUND_MODE_OBSERVE;
		mutex_unlock(&dropbehind_background_lock);
		goto out;
	}
	if (!strcmp(buf, "active")) {
		mutex_lock(&dropbehind_background_lock);
		dropbehind_background_mode = DROPBEHIND_BACKGROUND_MODE_ACTIVE;
		mutex_unlock(&dropbehind_background_lock);
		goto out;
	}
	if (!strcmp(buf, "disable")) {
		mutex_lock(&dropbehind_background_lock);
		dropbehind_background_mode = DROPBEHIND_BACKGROUND_MODE_DISABLED;
		mutex_unlock(&dropbehind_background_lock);
		goto out;
	}

	cursor = buf;
	line = strsep(&cursor, "\n");
	if (!line || strcmp(line, "replace")) {
		ret = -EINVAL;
		goto out;
	}

	parsed = kcalloc(DROPBEHIND_BACKGROUND_MAX_UIDS, sizeof(*parsed),
			 GFP_KERNEL);
	if (!parsed) {
		ret = -ENOMEM;
		goto out;
	}

	while ((line = strsep(&cursor, "\n")) != NULL) {
		if (!line[0])
			continue;
		if (count >= DROPBEHIND_BACKGROUND_MAX_UIDS) {
			ret = -E2BIG;
			goto out;
		}
		ret = dropbehind_background_parse_line(line, &parsed[count]);
		if (ret)
			goto out;
		count++;
	}

	mutex_lock(&dropbehind_background_lock);
	memset(dropbehind_background_uids, 0, sizeof(dropbehind_background_uids));
	memcpy(dropbehind_background_uids, parsed, sizeof(dropbehind_background_uids));
	dropbehind_background_uid_count = count;
	mutex_unlock(&dropbehind_background_lock);

out:
	kfree(parsed);
	kfree(buf);
	return ret ? ret : len;
}

static void dropbehind_background_show_entry(struct seq_file *m,
					     struct dropbehind_background_uid *entry)
{
	seq_printf(m,
		   "uid=%u state=%s keep_tail=%u batch_bytes=%u flags=0x%x observed_reads=%lld observed_bytes=%lld active_enables=%lld active_read_bytes=%lld drop_bytes=%lld final_drop_bytes=%lld skipped_nonreg=%lld skipped_write=%lld skipped_unsupported=%lld skipped_dax=%lld skipped_disabled=%lld skipped_observe=%lld skipped_exact=%lld disabled_by_backward=%lld\n",
		   __kuid_val(entry->uid),
		   dropbehind_uid_state_name(entry->state),
		   entry->keep_tail, entry->batch_bytes, entry->flags,
		   atomic64_read(&entry->observed_reads),
		   atomic64_read(&entry->observed_bytes),
		   atomic64_read(&entry->active_enables),
		   atomic64_read(&entry->active_read_bytes),
		   atomic64_read(&entry->drop_bytes),
		   atomic64_read(&entry->final_drop_bytes),
		   atomic64_read(&entry->skipped_nonreg),
		   atomic64_read(&entry->skipped_write),
		   atomic64_read(&entry->skipped_unsupported),
		   atomic64_read(&entry->skipped_dax),
		   atomic64_read(&entry->skipped_disabled),
		   atomic64_read(&entry->skipped_observe),
		   atomic64_read(&entry->skipped_exact),
		   atomic64_read(&entry->disabled_by_backward));
}

static int dropbehind_background_uids_show(struct seq_file *m, void *v)
{
	u32 i;

	mutex_lock(&dropbehind_background_lock);
	seq_printf(m, "mode=%s count=%u\n",
		   dropbehind_background_mode_name(dropbehind_background_mode),
		   dropbehind_background_uid_count);
	for (i = 0; i < DROPBEHIND_BACKGROUND_MAX_UIDS; i++) {
		if (dropbehind_background_uids[i].used)
			dropbehind_background_show_entry(m,
					&dropbehind_background_uids[i]);
	}
	mutex_unlock(&dropbehind_background_lock);
	return 0;
}

static int dropbehind_background_uids_open(struct inode *inode, struct file *file)
{
	return single_open(file, dropbehind_background_uids_show, NULL);
}

static const struct file_operations dropbehind_background_uids_fops = {
	.open = dropbehind_background_uids_open,
	.read = seq_read,
	.write = dropbehind_background_uids_write,
	.llseek = seq_lseek,
	.release = single_release,
};

void dropbehind_policy_account_background_drop(struct file *file, u64 bytes,
					       bool final)
{
	struct dropbehind_background_uid *entry;
	kuid_t uid;

	if (!bytes || READ_ONCE(file->f_dropbehind_source) !=
	    FILE_DROPBEHIND_SOURCE_BACKGROUND)
		return;

	uid = READ_ONCE(file->f_dropbehind_background_uid);
	entry = dropbehind_background_find(uid);
	if (entry) {
		if (final)
			atomic64_add(bytes, &entry->final_drop_bytes);
		else
			atomic64_add(bytes, &entry->drop_bytes);
	}
}

void dropbehind_policy_account_background_backward(struct file *file)
{
	struct dropbehind_background_uid *entry;
	kuid_t uid;

	if (READ_ONCE(file->f_dropbehind_source) !=
	    FILE_DROPBEHIND_SOURCE_BACKGROUND)
		return;

	uid = READ_ONCE(file->f_dropbehind_background_uid);
	entry = dropbehind_background_find(uid);
	if (entry)
		atomic64_inc(&entry->disabled_by_backward);
}

void dropbehind_background_maybe_enable(struct kiocb *iocb,
					size_t copied, loff_t read_start,
					loff_t read_end)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	struct dropbehind_background_uid *entry;
	enum dropbehind_background_mode mode;
	kuid_t uid = current_uid();
	u32 source;

	if (!copied || READ_ONCE(dropbehind_background_mode) ==
	    DROPBEHIND_BACKGROUND_MODE_DISABLED)
		return;

	mode = READ_ONCE(dropbehind_background_mode);
	entry = dropbehind_background_find(uid);
	if (!entry || READ_ONCE(entry->state) != DROPBEHIND_UID_STATE_BACKGROUND)
		return;

	atomic64_inc(&entry->observed_reads);
	atomic64_add(copied, &entry->observed_bytes);

	if (mode == DROPBEHIND_BACKGROUND_MODE_DISABLED) {
		atomic64_inc(&entry->skipped_disabled);
		return;
	}
	if (!S_ISREG(inode->i_mode)) {
		atomic64_inc(&entry->skipped_nonreg);
		return;
	}
	if (file->f_mode & FMODE_WRITE) {
		atomic64_inc(&entry->skipped_write);
		return;
	}
	if (!(file->f_op->fop_flags & FOP_DONTCACHE)) {
		atomic64_inc(&entry->skipped_unsupported);
		return;
	}
	if (IS_DAX(inode)) {
		atomic64_inc(&entry->skipped_dax);
		return;
	}
	if (mode == DROPBEHIND_BACKGROUND_MODE_OBSERVE) {
		atomic64_inc(&entry->skipped_observe);
		return;
	}

	spin_lock(&file->f_lock);
	source = file->f_dropbehind_source;
	if (source == FILE_DROPBEHIND_SOURCE_EXACT) {
		spin_unlock(&file->f_lock);
		atomic64_inc(&entry->skipped_exact);
		return;
	}
	if (source != FILE_DROPBEHIND_SOURCE_BACKGROUND) {
		u32 state_flags = FILE_DROPBEHIND_ENABLED;

		if (READ_ONCE(entry->flags) & DROPBEHIND_POLICY_F_FINAL_DROP)
			state_flags |= FILE_DROPBEHIND_FINAL_DROP;
		file->f_iocb_flags |= IOCB_DONTCACHE;
		file->f_dropbehind_state |= state_flags;
		file->f_dropbehind_state &= ~FILE_DROPBEHIND_DISABLED_BY_BACKWARD;
		file->f_dropbehind_keep_tail = READ_ONCE(entry->keep_tail);
		file->f_dropbehind_batch_bytes = READ_ONCE(entry->batch_bytes);
		file->f_dropbehind_dropped_upto = 0;
		file->f_dropbehind_max_seen_pos = read_start;
		file->f_dropbehind_policy_rule_id = 0;
		file->f_dropbehind_source = FILE_DROPBEHIND_SOURCE_BACKGROUND;
		file->f_dropbehind_background_uid = entry->uid;
		atomic64_inc(&entry->active_enables);
	}
	spin_unlock(&file->f_lock);
	atomic64_add(copied, &entry->active_read_bytes);

	(void)read_end;
}

static int dropbehind_policy_rules_show(struct seq_file *m, void *v)
{
	u32 i;

	mutex_lock(&dropbehind_policy_lock);
	seq_printf(m, "count=%u\n", dropbehind_rule_count);
	for (i = 0; i < dropbehind_rule_count; i++) {
		struct dropbehind_policy_rule *rule = &dropbehind_rules[i];

		seq_printf(m,
			   "id=%u uid=%u min_size=%llu max_size=%llu keep_tail=%u batch_bytes=%u flags=0x%x open_matches=%lld enabled=%lld drop_bytes=%lld final_drop_bytes=%lld path=%s\n",
			   rule->id, __kuid_val(rule->uid),
			   rule->min_size, rule->max_size,
			   rule->keep_tail, rule->batch_bytes, rule->flags,
			   atomic64_read(&rule->open_matches),
			   atomic64_read(&rule->enabled),
			   atomic64_read(&rule->drop_bytes),
			   atomic64_read(&rule->final_drop_bytes),
			   rule->path);
	}
	mutex_unlock(&dropbehind_policy_lock);
	return 0;
}

static int dropbehind_policy_parse_rule(char *line,
					struct dropbehind_policy_rule *rule,
					u32 id)
{
	unsigned int uid;
	unsigned int keep_tail = DROPBEHIND_POLICY_DEFAULT_KEEP_TAIL;
	unsigned int batch_bytes = DROPBEHIND_POLICY_DEFAULT_BATCH_BYTES;
	unsigned int flags = DROPBEHIND_POLICY_F_FINAL_DROP;
	unsigned long long min_size;
	unsigned long long max_size = 0;
	char path[DROPBEHIND_POLICY_MAX_PATH];
	int matched;

	matched = sscanf(line,
			 "uid=%u min_size=%llu max_size=%llu keep_tail=%u batch_bytes=%u flags=%x path=%511s",
			 &uid, &min_size, &max_size, &keep_tail, &batch_bytes,
			 &flags, path);
	if (matched != 7) {
		max_size = 0;
		keep_tail = DROPBEHIND_POLICY_DEFAULT_KEEP_TAIL;
		batch_bytes = DROPBEHIND_POLICY_DEFAULT_BATCH_BYTES;
		flags = DROPBEHIND_POLICY_F_FINAL_DROP;
		matched = sscanf(line, "uid=%u min_size=%llu path=%511s",
				 &uid, &min_size, path);
		if (matched != 3)
			return -EINVAL;
	}

	if (path[0] != '/')
		return -EINVAL;
	if (!min_size)
		return -EINVAL;
	if (!batch_bytes)
		return -EINVAL;

	memset(rule, 0, sizeof(*rule));
	rule->id = id;
	rule->uid = KUIDT_INIT(uid);
	rule->min_size = min_size;
	rule->max_size = max_size;
	rule->keep_tail = keep_tail;
	rule->batch_bytes = batch_bytes;
	rule->flags = flags;
	strscpy(rule->path, path, sizeof(rule->path));
	return 0;
}

static ssize_t dropbehind_policy_rules_write(struct file *file,
					     const char __user *ubuf,
					     size_t len, loff_t *ppos)
{
	struct dropbehind_policy_rule *parsed = NULL;
	char *buf, *line, *cursor;
	u32 count = 0;
	int ret = 0;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (!len || len > PAGE_SIZE)
		return -EINVAL;

	buf = memdup_user_nul(ubuf, len);
	if (IS_ERR(buf))
		return PTR_ERR(buf);

	cursor = buf;
	line = strsep(&cursor, "\n");
	if (!line) {
		ret = -EINVAL;
		goto out;
	}

	if (!strcmp(line, "clear")) {
		mutex_lock(&dropbehind_policy_lock);
		dropbehind_policy_clear_locked();
		mutex_unlock(&dropbehind_policy_lock);
		goto out;
	}

	if (strcmp(line, "replace")) {
		ret = -EINVAL;
		goto out;
	}

	parsed = kcalloc(DROPBEHIND_POLICY_MAX_RULES, sizeof(*parsed),
			 GFP_KERNEL);
	if (!parsed) {
		ret = -ENOMEM;
		goto out;
	}

	while ((line = strsep(&cursor, "\n")) != NULL) {
		if (!line[0])
			continue;
		if (count >= DROPBEHIND_POLICY_MAX_RULES) {
			ret = -E2BIG;
			goto out;
		}
		ret = dropbehind_policy_parse_rule(line, &parsed[count], count + 1);
		if (ret)
			goto out;
		count++;
	}

	mutex_lock(&dropbehind_policy_lock);
	dropbehind_policy_clear_locked();
	memcpy(dropbehind_rules, parsed, sizeof(dropbehind_rules));
	WRITE_ONCE(dropbehind_rule_count, count);
	mutex_unlock(&dropbehind_policy_lock);

out:
	kfree(parsed);
	kfree(buf);
	return ret ? ret : len;
}

static int dropbehind_policy_rules_open(struct inode *inode, struct file *file)
{
	return single_open(file, dropbehind_policy_rules_show, NULL);
}

static const struct file_operations dropbehind_policy_rules_fops = {
	.open = dropbehind_policy_rules_open,
	.read = seq_read,
	.write = dropbehind_policy_rules_write,
	.llseek = seq_lseek,
	.release = single_release,
};

static bool dropbehind_policy_size_matches(const struct dropbehind_policy_rule *rule,
					   loff_t size)
{
	if (size < rule->min_size)
		return false;
	if (rule->max_size && size > rule->max_size)
		return false;
	return true;
}

static void dropbehind_policy_apply_rule(struct file *file,
					 struct dropbehind_policy_rule *rule)
{
	u32 state_flags = 0;

	if (rule->flags & DROPBEHIND_POLICY_F_FINAL_DROP)
		state_flags |= FILE_DROPBEHIND_FINAL_DROP;

	if (!file_dropbehind_enable(file, rule->keep_tail, rule->batch_bytes,
				    state_flags, rule->id)) {
		atomic64_inc(&rule->enabled);
		atomic64_inc(&rule->open_matches);
	}
}

void dropbehind_policy_maybe_enable(struct file *file)
{
	struct inode *inode;
	char *buf, *path;
	kuid_t uid = current_uid();
	loff_t size;
	u32 count, i;

	count = READ_ONCE(dropbehind_rule_count);
	if (!count)
		return;

	inode = file_inode(file);
	if (!S_ISREG(inode->i_mode))
		return;
	if (file->f_mode & FMODE_WRITE)
		return;
	if (!(file->f_op->fop_flags & FOP_DONTCACHE))
		return;
	if (IS_DAX(inode))
		return;

	size = i_size_read(inode);
	buf = __getname();
	if (!buf)
		return;

	path = file_path(file, buf, PATH_MAX);
	if (IS_ERR(path))
		goto out;

	mutex_lock(&dropbehind_policy_lock);
	count = dropbehind_rule_count;
	for (i = 0; i < count; i++) {
		struct dropbehind_policy_rule *rule = &dropbehind_rules[i];

		if (!uid_eq(uid, rule->uid))
			continue;
		if (!dropbehind_policy_size_matches(rule, size))
			continue;
		if (dropbehind_policy_path_matches(path, rule)) {
			dropbehind_policy_apply_rule(file, rule);
			break;
		}
	}
	mutex_unlock(&dropbehind_policy_lock);

out:
	__putname(buf);
}

void dropbehind_policy_account_drop(struct file *file, u64 bytes, bool final)
{
	u32 id = READ_ONCE(file->f_dropbehind_policy_rule_id);
	struct dropbehind_policy_rule *rule;

	if (!id || !bytes)
		return;

	mutex_lock(&dropbehind_policy_lock);
	if (id > dropbehind_rule_count)
		goto out;
	rule = &dropbehind_rules[id - 1];
	if (rule->id != id)
		goto out;

	atomic64_add(bytes, &rule->drop_bytes);
	if (final)
		atomic64_add(bytes, &rule->final_drop_bytes);
out:
	mutex_unlock(&dropbehind_policy_lock);
}

static int __init dropbehind_policy_init(void)
{
	dropbehind_policy_dir = debugfs_create_dir("dropbehind_policy", NULL);
	debugfs_create_file("rules", 0600, dropbehind_policy_dir, NULL,
			    &dropbehind_policy_rules_fops);
	debugfs_create_file("read_latency", 0600, dropbehind_policy_dir, NULL,
			    &dropbehind_read_latency_fops);
	debugfs_create_file("background_uids", 0600, dropbehind_policy_dir, NULL,
			    &dropbehind_background_uids_fops);
	return 0;
}
fs_initcall(dropbehind_policy_init);
