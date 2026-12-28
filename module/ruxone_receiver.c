// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone status files: the device class /sys/class/ruxone with one device
 * rx<N> per bound receiver, below its USB interface. The kernel's Rust API
 * has no device class or attribute abstraction for this yet, so it lives in
 * C; what the files say is decided in Rust (status.rs, ruxone_main.rs).
 *
 * The status changes in the event work and at a write to "restart". A write to
 * "pairing" stores the wish and kicks the event work, which takes it with
 * ruxone_receiver_take_pairing().
 */
#include <linux/array_size.h>
#include <linux/atomic.h>
#include <linux/bits.h>
#include <linux/device.h>
#include <linux/device/class.h>
#include <linux/kstrtox.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/timekeeping.h>
#include <linux/usb.h>

#include "ruxone_shim.h"
#include "ruxone_sysfs.h"

/* Version of the interface: names, formats and meaning of the files. */
#define RUXONE_ABI "1.0"
/* Longest pairing window that can be asked for. */
#define RUXONE_PAIRING_MAX_S 3600

enum ruxone_receiver_change {
	RUXONE_CHANGED_STATE = BIT(0),
	RUXONE_CHANGED_CHANNEL = BIT(1),
	RUXONE_CHANGED_FIRMWARE = BIT(2),
	RUXONE_CHANGED_PAIRING = BIT(3),
};

/* In the order of the bits above. */
static const char * const ruxone_receiver_changes[] = {
	"state", "channel", "firmware", "pairing",
};

struct ruxone_receiver {
	struct device dev;
	struct ruxone_shim *shim;
	/* Protects the fields below. */
	struct mutex lock;
	struct ruxone_receiver_status status;
	/* End of the pairing window (ruxone_shim_now_ms()), 0 if closed. */
	u64 pairing_until;
	/* A restart was asked for and has not begun yet. */
	bool restart;
	/* Being removed: nothing is started any more. */
	bool gone;
	/* Pairing window asked for in seconds (0: close it), or -1. */
	atomic_t pairing_wanted;
	struct ruxone_notify notify;
};

static const char * const ruxone_receiver_states[] = {
	[RUXONE_RECEIVER_STARTING] = "starting",
	[RUXONE_RECEIVER_READY] = "ready",
	[RUXONE_RECEIVER_NO_FIRMWARE] = "no-firmware",
	[RUXONE_RECEIVER_ERROR] = "error",
};

static struct ruxone_receiver *to_receiver(struct device *dev)
{
	return container_of(dev, struct ruxone_receiver, dev);
}

static ssize_t state_show(struct device *dev, struct device_attribute *attr,
			  char *buf)
{
	struct ruxone_receiver *rx = to_receiver(dev);

	guard(mutex)(&rx->lock);
	return sysfs_emit(buf, "%s\n", ruxone_receiver_states[rx->status.state]);
}
static DEVICE_ATTR_RO(state);

static ssize_t state_detail_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct ruxone_receiver *rx = to_receiver(dev);

	guard(mutex)(&rx->lock);
	return sysfs_emit(buf, "%s\n", rx->status.detail ?: "");
}
static DEVICE_ATTR_RO(state_detail);

static ssize_t channel_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	struct ruxone_receiver *rx = to_receiver(dev);

	guard(mutex)(&rx->lock);
	return sysfs_emit(buf, "%u\n", rx->status.channel);
}
static DEVICE_ATTR_RO(channel);

static ssize_t firmware_name_show(struct device *dev,
				  struct device_attribute *attr, char *buf)
{
	struct ruxone_receiver *rx = to_receiver(dev);

	guard(mutex)(&rx->lock);
	return sysfs_emit(buf, "%s\n", rx->status.firmware_name ?: "");
}
static DEVICE_ATTR_RO(firmware_name);

static ssize_t firmware_sha256_show(struct device *dev,
				    struct device_attribute *attr, char *buf)
{
	struct ruxone_receiver *rx = to_receiver(dev);

	guard(mutex)(&rx->lock);
	if (!rx->status.firmware_loaded)
		return sysfs_emit(buf, "\n");
	return sysfs_emit(buf, "%*phN\n", (int)sizeof(rx->status.firmware_sha256),
			  rx->status.firmware_sha256);
}
static DEVICE_ATTR_RO(firmware_sha256);

/* Start the receiver again now, instead of at the next automatic attempt. */
static ssize_t restart_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	struct ruxone_receiver *rx = to_receiver(dev);

	if (!sysfs_streq(buf, "1"))
		return -EINVAL;

	guard(mutex)(&rx->lock);
	if (rx->gone)
		return -ENODEV;
	if (rx->status.state != RUXONE_RECEIVER_NO_FIRMWARE &&
	    rx->status.state != RUXONE_RECEIVER_ERROR)
		return -EAGAIN;

	rx->status.state = RUXONE_RECEIVER_STARTING;
	rx->status.detail = NULL;
	rx->restart = true;
	ruxone_notify_changed(&rx->notify, RUXONE_CHANGED_STATE);
	ruxone_shim_start(rx->shim);
	return count;
}
static DEVICE_ATTR_WO(restart);

/* Seconds left in the pairing window; an open one never shows 0. */
static ssize_t pairing_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	struct ruxone_receiver *rx = to_receiver(dev);
	u64 now = ruxone_shim_now_ms();
	u64 left = 0;

	guard(mutex)(&rx->lock);
	if (rx->pairing_until > now)
		left = DIV_ROUND_UP_ULL(rx->pairing_until - now, 1000);
	else if (rx->pairing_until)
		left = 1;
	return sysfs_emit(buf, "%llu\n", left);
}

/* Open the pairing window for that many seconds from now, or close it. */
static ssize_t pairing_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	struct ruxone_receiver *rx = to_receiver(dev);
	unsigned int seconds;

	if (kstrtouint(buf, 10, &seconds) || seconds > RUXONE_PAIRING_MAX_S)
		return -EINVAL;

	guard(mutex)(&rx->lock);
	if (rx->gone)
		return -ENODEV;
	if (rx->status.state != RUXONE_RECEIVER_READY)
		return -EAGAIN;

	atomic_set(&rx->pairing_wanted, seconds);
	/* Just before the events start this does nothing; they start with it. */
	ruxone_shim_kick(rx->shim);
	return count;
}
static DEVICE_ATTR_RW(pairing);

/* When the pairing window ends: CLOCK_BOOTTIME in ms. */
static ssize_t pairing_ends_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct ruxone_receiver *rx = to_receiver(dev);
	ktime_t ends;

	guard(mutex)(&rx->lock);
	if (!rx->pairing_until)
		return sysfs_emit(buf, "0\n");
	ends = ktime_mono_to_any(ms_to_ktime(rx->pairing_until), TK_OFFS_BOOT);
	return sysfs_emit(buf, "%lld\n", ktime_to_ms(ends));
}
static DEVICE_ATTR_RO(pairing_ends);

static struct attribute *ruxone_receiver_attrs[] = {
	&dev_attr_state.attr,
	&dev_attr_state_detail.attr,
	&dev_attr_channel.attr,
	&dev_attr_firmware_name.attr,
	&dev_attr_firmware_sha256.attr,
	&dev_attr_restart.attr,
	&dev_attr_pairing.attr,
	&dev_attr_pairing_ends.attr,
	NULL,
};
ATTRIBUTE_GROUPS(ruxone_receiver);

static void ruxone_receiver_release(struct device *dev)
{
	kfree(to_receiver(dev));
}

static const struct device_type ruxone_receiver_type = {
	/* DEVTYPE in the uevents. */
	.name = "receiver",
	.groups = ruxone_receiver_groups,
	.release = ruxone_receiver_release,
};

static ssize_t abi_show(const struct class *class,
			const struct class_attribute *attr, char *buf)
{
	return sysfs_emit(buf, RUXONE_ABI "\n");
}
static CLASS_ATTR_RO(abi);

/* Names of the optional parts of the interface that this module has. */
static ssize_t features_show(const struct class *class,
			     const struct class_attribute *attr, char *buf)
{
	return sysfs_emit(buf,
			  "pairing input battery guide-led headset power-off rumble rumble-strength trigger-rumble serial wake idle-power-off chatpad\n");
}
static CLASS_ATTR_RO(features);

/* USB product IDs in the driver's device table (vendor 045e). */
static ssize_t supported_products_show(const struct class *class,
				       const struct class_attribute *attr,
				       char *buf)
{
	return sysfs_emit(buf, "02fe 02e6 02f9 091e\n");
}
static CLASS_ATTR_RO(supported_products);

static struct attribute *ruxone_class_attrs[] = {
	&class_attr_abi.attr,
	&class_attr_features.attr,
	&class_attr_supported_products.attr,
	NULL,
};
ATTRIBUTE_GROUPS(ruxone_class);

const struct class ruxone_class = {
	.name = "ruxone",
	.class_groups = ruxone_class_groups,
};

/* Before the USB driver is registered. */
int ruxone_class_register(void)
{
	return class_register(&ruxone_class);
}

/* After the USB driver is gone. */
void ruxone_class_unregister(void)
{
	class_unregister(&ruxone_class);
}

/* Add the device of the receiver @shim, in state "starting". */
int ruxone_receiver_new(struct ruxone_shim *shim, struct ruxone_receiver **out)
{
	struct ruxone_receiver *rx;
	int err;

	rx = kzalloc_obj(*rx, GFP_KERNEL);
	if (!rx)
		return -ENOMEM;

	rx->shim = shim;
	mutex_init(&rx->lock);
	atomic_set(&rx->pairing_wanted, -1);
	device_initialize(&rx->dev);
	ruxone_notify_init(&rx->notify, &rx->dev, ruxone_receiver_changes,
			   ARRAY_SIZE(ruxone_receiver_changes));
	rx->dev.class = &ruxone_class;
	rx->dev.type = &ruxone_receiver_type;
	rx->dev.parent = &ruxone_shim_interface(shim)->dev;
	err = dev_set_name(&rx->dev, "rx%d", ruxone_shim_index(shim));
	if (!err)
		err = device_add(&rx->dev);
	if (err) {
		put_device(&rx->dev);
		return err;
	}
	*out = rx;
	return 0;
}

/* An attempt to start the receiver begins: it answers a restart asked for. */
void ruxone_receiver_begin(struct ruxone_receiver *rx)
{
	guard(mutex)(&rx->lock);
	rx->restart = false;
}

/* Take over @status and announce what changed. */
void ruxone_receiver_update(struct ruxone_receiver *rx,
			    const struct ruxone_receiver_status *status)
{
	const struct ruxone_receiver_status *old = &rx->status;
	struct ruxone_receiver_status new = *status;
	unsigned int what = 0;

	guard(mutex)(&rx->lock);
	/* The attempt that was asked for during this failed one comes next. */
	if (rx->restart && new.state != RUXONE_RECEIVER_READY) {
		new.state = RUXONE_RECEIVER_STARTING;
		new.detail = NULL;
	}
	if (new.state != old->state ||
	    strcmp(new.detail ?: "", old->detail ?: ""))
		what |= RUXONE_CHANGED_STATE;
	if (new.channel != old->channel)
		what |= RUXONE_CHANGED_CHANNEL;
	if (strcmp(new.firmware_name ?: "", old->firmware_name ?: "") ||
	    new.firmware_loaded != old->firmware_loaded ||
	    memcmp(new.firmware_sha256, old->firmware_sha256,
		   sizeof(old->firmware_sha256)))
		what |= RUXONE_CHANGED_FIRMWARE;
	rx->status = new;
	ruxone_notify_changed(&rx->notify, what);
}

/* A controller found the receiver: a warning about its radio is void. */
void ruxone_receiver_heard(struct ruxone_receiver *rx)
{
	guard(mutex)(&rx->lock);
	if (rx->status.state != RUXONE_RECEIVER_READY || !rx->status.detail)
		return;
	rx->status.detail = NULL;
	ruxone_notify_changed(&rx->notify, RUXONE_CHANGED_STATE);
}

/* The receiver moved to @channel. */
void ruxone_receiver_set_channel(struct ruxone_receiver *rx, u8 channel)
{
	guard(mutex)(&rx->lock);
	if (rx->status.channel == channel)
		return;
	rx->status.channel = channel;
	ruxone_notify_changed(&rx->notify, RUXONE_CHANGED_CHANNEL);
}

/* The pairing window ends at @until (ruxone_shim_now_ms()); 0: closed. */
void ruxone_receiver_set_pairing(struct ruxone_receiver *rx, u64 until)
{
	guard(mutex)(&rx->lock);
	if (rx->pairing_until == until)
		return;
	rx->pairing_until = until;
	ruxone_notify_changed(&rx->notify, RUXONE_CHANGED_PAIRING);
}

/*
 * The pairing window asked for since the last call, in seconds (0: close it);
 * -1 if none.
 */
int ruxone_receiver_take_pairing(struct ruxone_receiver *rx)
{
	return atomic_xchg(&rx->pairing_wanted, -1);
}

/* Parent of the receiver's controllers. */
struct device *ruxone_receiver_device(struct ruxone_receiver *rx)
{
	return &rx->dev;
}

/* Remove the device. The shim must still be live (it may be stopped). */
void ruxone_receiver_free(struct ruxone_receiver *rx)
{
	if (!rx)
		return;

	mutex_lock(&rx->lock);
	rx->gone = true;
	mutex_unlock(&rx->lock);
	ruxone_notify_stop(&rx->notify);
	/* Waits for reads and writes of the files that are in progress. */
	device_unregister(&rx->dev);
}
