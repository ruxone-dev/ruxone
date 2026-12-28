// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone controller devices: one device rx<R>gip<N> in /sys/class/ruxone per
 * associated controller, below its receiver's. Its input device, battery and
 * Guide light are its children. What the files say is decided in Rust
 * (status.rs, ruxone_main.rs).
 *
 * The status changes in the event work only. Writing "disconnect", "chatpad" or
 * a rumble file stores the wish and kicks the event work, which takes it with
 * ruxone_controller_take_disconnect(), ruxone_controller_chatpad() and
 * ruxone_controller_take_rumble().
 *
 * The serial number identifies somebody's controller: only root may read it,
 * and it must not appear in a log line or uevent.
 */
#include <linux/array_size.h>
#include <linux/atomic.h>
#include <linux/bits.h>
#include <linux/device.h>
#include <linux/kstrtox.h>
#include <linux/minmax.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/timekeeping.h>

#include "ruxone_shim.h"
#include "ruxone_sysfs.h"

enum ruxone_controller_change {
	RUXONE_CHANGED_STATE = BIT(0),
	RUXONE_CHANGED_IDS = BIT(1),
	RUXONE_CHANGED_FIRMWARE_VERSION = BIT(2),
	RUXONE_CHANGED_BATTERY_TYPE = BIT(3),
	RUXONE_CHANGED_SERIAL = BIT(4),
	RUXONE_CHANGED_TRIGGER_RUMBLE = BIT(5),
	RUXONE_CHANGED_AUTHENTICATED = BIT(6),
	RUXONE_CHANGED_CHATPAD = BIT(7),
};

/* In the order of the bits above. */
static const char * const ruxone_controller_changes[] = {
	"state", "ids", "firmware_version", "battery_type", "serial",
	"trigger_rumble", "authenticated", "chatpad",
};

struct ruxone_controller {
	struct device dev;
	struct ruxone_shim *shim;
	/* Fixed while the device exists. */
	u8 slot;
	bool paired;
	u64 connected_since;
	/* Protects the status, the serial number, chatpad and the rumble files. */
	struct mutex lock;
	struct ruxone_controller_status status;
	char serial[RUXONE_SERIAL_MAX + 1];
	/* A Chatpad on it may type. Never without a known serial number. */
	bool chatpad;
	struct ruxone_controller_rumble rumble;
	/* Switching off was asked for and not taken yet. */
	atomic_t disconnect;
	struct ruxone_notify notify;
};

static const char * const ruxone_controller_states[] = {
	[RUXONE_CONTROLLER_CONNECTING] = "connecting",
	[RUXONE_CONTROLLER_AUTHENTICATING] = "authenticating",
	[RUXONE_CONTROLLER_CONNECTED] = "connected",
	[RUXONE_CONTROLLER_FAILED] = "failed",
};

static const char * const ruxone_battery_types[] = {
	[RUXONE_BATTERY_TYPE_UNKNOWN] = "unknown",
	[RUXONE_BATTERY_TYPE_NONE] = "none",
	[RUXONE_BATTERY_TYPE_STANDARD] = "standard",
	[RUXONE_BATTERY_TYPE_RECHARGEABLE] = "rechargeable",
};

static const char * const ruxone_serial_states[] = {
	[RUXONE_SERIAL_PENDING] = "pending",
	[RUXONE_SERIAL_KNOWN] = "known",
	[RUXONE_SERIAL_NONE] = "none",
};

static struct ruxone_controller *to_controller(struct device *dev)
{
	return container_of(dev, struct ruxone_controller, dev);
}

static ssize_t state_show(struct device *dev, struct device_attribute *attr,
			  char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%s\n",
			  ruxone_controller_states[controller->status.state]);
}
static DEVICE_ATTR_RO(state);

static ssize_t authenticated_show(struct device *dev,
				  struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%d\n", controller->status.authenticated);
}
static DEVICE_ATTR_RO(authenticated);

static ssize_t vendor_id_show(struct device *dev, struct device_attribute *attr,
			      char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%04x\n", controller->status.vendor);
}
static DEVICE_ATTR_RO(vendor_id);

static ssize_t product_id_show(struct device *dev,
			       struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%04x\n", controller->status.product);
}
static DEVICE_ATTR_RO(product_id);

static ssize_t firmware_version_show(struct device *dev,
				     struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);
	const u16 *version = controller->status.firmware;

	guard(mutex)(&controller->lock);
	if (!controller->status.announced)
		return sysfs_emit(buf, "\n");
	return sysfs_emit(buf, "%u.%u\n", version[0], version[1]);
}
static DEVICE_ATTR_RO(firmware_version);

/* All four numbers of a version from the announce, empty before it. */
static ssize_t ruxone_controller_version_show(struct ruxone_controller *controller,
					      const u16 *version, char *buf)
{
	guard(mutex)(&controller->lock);
	if (!controller->status.announced)
		return sysfs_emit(buf, "\n");
	return sysfs_emit(buf, "%u.%u.%u.%u\n", version[0], version[1],
			  version[2], version[3]);
}

static ssize_t firmware_version_full_show(struct device *dev,
					  struct device_attribute *attr,
					  char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	return ruxone_controller_version_show(controller,
					      controller->status.firmware, buf);
}
static DEVICE_ATTR_RO(firmware_version_full);

static ssize_t hardware_version_show(struct device *dev,
				     struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	return ruxone_controller_version_show(controller,
					      controller->status.hardware, buf);
}
static DEVICE_ATTR_RO(hardware_version);

static ssize_t battery_type_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%s\n",
			  ruxone_battery_types[controller->status.battery_type]);
}
static DEVICE_ATTR_RO(battery_type);

static ssize_t slot_show(struct device *dev, struct device_attribute *attr,
			 char *buf)
{
	return sysfs_emit(buf, "%u\n", to_controller(dev)->slot);
}
static DEVICE_ATTR_RO(slot);

static ssize_t connected_since_show(struct device *dev,
				    struct device_attribute *attr, char *buf)
{
	return sysfs_emit(buf, "%llu\n", to_controller(dev)->connected_since);
}
static DEVICE_ATTR_RO(connected_since);

static ssize_t paired_show(struct device *dev, struct device_attribute *attr,
			   char *buf)
{
	return sysfs_emit(buf, "%d\n", to_controller(dev)->paired);
}
static DEVICE_ATTR_RO(paired);

static ssize_t serial_state_show(struct device *dev,
				 struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%s\n",
			  ruxone_serial_states[controller->status.serial_state]);
}
static DEVICE_ATTR_RO(serial_state);

/* Empty unless serial_state is "known". */
static ssize_t serial_show(struct device *dev, struct device_attribute *attr,
			   char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	if (controller->status.serial_state != RUXONE_SERIAL_KNOWN)
		return sysfs_emit(buf, "\n");
	return sysfs_emit(buf, "%s\n", controller->serial);
}
static DEVICE_ATTR_ADMIN_RO(serial);

/*
 * Whether a Chatpad on this controller may type. The handshake does not prove
 * who a controller is, so anybody in radio range could offer one: it takes a
 * serial number by which the writer knows the controller.
 */
static ssize_t chatpad_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%d\n", controller->chatpad);
}

static ssize_t chatpad_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t count)
{
	struct ruxone_controller *controller = to_controller(dev);
	u8 value;

	if (kstrtou8(buf, 10, &value) || value > 1)
		return -EINVAL;

	scoped_guard(mutex, &controller->lock) {
		if (value &&
		    controller->status.serial_state != RUXONE_SERIAL_KNOWN)
			return -EAGAIN;
		if (value == controller->chatpad)
			return count;
		controller->chatpad = value;
		ruxone_notify_changed(&controller->notify,
				      RUXONE_CHANGED_CHATPAD);
	}
	ruxone_shim_kick(controller->shim);
	return count;
}
static DEVICE_ATTR_RW(chatpad);

/* Whether a game's rumble plays on the trigger motors too. */
static ssize_t trigger_rumble_show(struct device *dev,
				   struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%d\n", controller->rumble.follow);
}

static ssize_t trigger_rumble_store(struct device *dev,
				    struct device_attribute *attr,
				    const char *buf, size_t count)
{
	struct ruxone_controller *controller = to_controller(dev);
	bool follow;
	u8 value;

	if (kstrtou8(buf, 10, &value) || value > 1)
		return -EINVAL;

	follow = value;
	scoped_guard(mutex, &controller->lock) {
		if (follow == controller->rumble.follow)
			return count;
		controller->rumble.follow = follow;
		ruxone_notify_changed(&controller->notify,
				      RUXONE_CHANGED_TRIGGER_RUMBLE);
	}
	ruxone_shim_kick(controller->shim);
	return count;
}
static DEVICE_ATTR_RW(trigger_rumble);

/* Strength of a game's rumble in percent. */
static ssize_t rumble_strength_show(struct device *dev,
				    struct device_attribute *attr, char *buf)
{
	struct ruxone_controller *controller = to_controller(dev);

	guard(mutex)(&controller->lock);
	return sysfs_emit(buf, "%u\n", controller->rumble.strength);
}

static ssize_t rumble_strength_store(struct device *dev,
				     struct device_attribute *attr,
				     const char *buf, size_t count)
{
	struct ruxone_controller *controller = to_controller(dev);
	u8 strength;

	if (kstrtou8(buf, 10, &strength) || strength > 100)
		return -EINVAL;

	scoped_guard(mutex, &controller->lock)
		controller->rumble.strength = strength;
	ruxone_shim_kick(controller->shim);
	return count;
}
static DEVICE_ATTR_RW(rumble_strength);

/* Run both main motors for a moment. */
static ssize_t test_rumble_store(struct device *dev,
				 struct device_attribute *attr, const char *buf,
				 size_t count)
{
	struct ruxone_controller *controller = to_controller(dev);

	if (!sysfs_streq(buf, "1"))
		return -EINVAL;

	scoped_guard(mutex, &controller->lock) {
		if (controller->status.state != RUXONE_CONTROLLER_CONNECTED)
			return -EAGAIN;
		controller->rumble.test = true;
	}
	ruxone_shim_kick(controller->shim);
	return count;
}
static DEVICE_ATTR_WO(test_rumble);

/* Read exactly @count numbers separated by single spaces. */
static int parse_numbers(const char *buf, u16 *values, unsigned int count)
{
	char copy[32];
	char *rest = copy;
	unsigned int n = 0;
	char *word;

	if (strscpy(copy, buf) < 0)
		return -EINVAL;
	while ((word = strsep(&rest, " "))) {
		if (n == count || kstrtou16(word, 10, &values[n++]))
			return -EINVAL;
	}
	return n == count ? 0 : -EINVAL;
}

/* Run the trigger motors: "<left> <right> <milliseconds>". */
static ssize_t rumble_triggers_store(struct device *dev,
				     struct device_attribute *attr,
				     const char *buf, size_t count)
{
	struct ruxone_controller *controller = to_controller(dev);
	u16 values[3];

	if (parse_numbers(buf, values, ARRAY_SIZE(values)))
		return -EINVAL;
	if (values[0] > 100 || values[1] > 100 || !values[2] ||
	    values[2] > 5000)
		return -EINVAL;

	scoped_guard(mutex, &controller->lock) {
		if (controller->status.state != RUXONE_CONTROLLER_CONNECTED)
			return -EAGAIN;
		controller->rumble.left = values[0];
		controller->rumble.right = values[1];
		controller->rumble.milliseconds = values[2];
		controller->rumble.triggers = true;
	}
	ruxone_shim_kick(controller->shim);
	return count;
}
static DEVICE_ATTR_WO(rumble_triggers);

/* Switch the controller off. */
static ssize_t disconnect_store(struct device *dev,
				struct device_attribute *attr, const char *buf,
				size_t count)
{
	struct ruxone_controller *controller = to_controller(dev);

	if (!sysfs_streq(buf, "1"))
		return -EINVAL;

	atomic_set(&controller->disconnect, 1);
	ruxone_shim_kick(controller->shim);
	return count;
}
static DEVICE_ATTR_WO(disconnect);

static struct attribute *ruxone_controller_attrs[] = {
	&dev_attr_state.attr,
	&dev_attr_authenticated.attr,
	&dev_attr_vendor_id.attr,
	&dev_attr_product_id.attr,
	&dev_attr_firmware_version.attr,
	&dev_attr_firmware_version_full.attr,
	&dev_attr_hardware_version.attr,
	&dev_attr_battery_type.attr,
	&dev_attr_slot.attr,
	&dev_attr_connected_since.attr,
	&dev_attr_paired.attr,
	&dev_attr_serial_state.attr,
	&dev_attr_serial.attr,
	&dev_attr_chatpad.attr,
	&dev_attr_trigger_rumble.attr,
	&dev_attr_rumble_strength.attr,
	&dev_attr_test_rumble.attr,
	&dev_attr_rumble_triggers.attr,
	&dev_attr_disconnect.attr,
	NULL,
};
ATTRIBUTE_GROUPS(ruxone_controller);

static void ruxone_controller_release(struct device *dev)
{
	kfree(to_controller(dev));
}

static const struct device_type ruxone_controller_type = {
	/* DEVTYPE in the uevents. */
	.name = "controller",
	.groups = ruxone_controller_groups,
	.release = ruxone_controller_release,
};

/*
 * Add the device of GIP client @client, which associated just now, in state
 * "connecting". Event work only, like the functions below.
 */
int ruxone_controller_new(struct ruxone_shim *shim, u8 client, bool paired,
			  struct ruxone_controller **out)
{
	struct ruxone_controller *controller;
	int err;

	if (!shim || !out)
		return -EINVAL;

	controller = kzalloc_obj(*controller, GFP_KERNEL);
	if (!controller)
		return -ENOMEM;

	controller->shim = shim;
	controller->slot = client;
	controller->paired = paired;
	controller->connected_since = ktime_to_ms(ktime_get_boottime());
	controller->rumble.strength = 100;
	mutex_init(&controller->lock);
	device_initialize(&controller->dev);
	ruxone_notify_init(&controller->notify, &controller->dev,
			   ruxone_controller_changes,
			   ARRAY_SIZE(ruxone_controller_changes));
	controller->dev.class = &ruxone_class;
	controller->dev.type = &ruxone_controller_type;
	controller->dev.parent = ruxone_shim_receiver_device(shim);
	err = dev_set_name(&controller->dev, "rx%dgip%u",
			   ruxone_shim_index(shim), client);
	if (!err)
		err = device_add(&controller->dev);
	if (err) {
		put_device(&controller->dev);
		return err;
	}
	*out = controller;
	return 0;
}

/* Parent of the controller's input device, battery and light. */
struct device *ruxone_controller_device(struct ruxone_controller *controller)
{
	return &controller->dev;
}

/* Take over @status and announce what changed. */
void ruxone_controller_update(struct ruxone_controller *controller,
			      const struct ruxone_controller_status *status)
{
	const struct ruxone_controller_status *old = &controller->status;
	unsigned int what = 0;

	guard(mutex)(&controller->lock);
	if (status->state != old->state)
		what |= RUXONE_CHANGED_STATE;
	if (status->vendor != old->vendor || status->product != old->product)
		what |= RUXONE_CHANGED_IDS;
	if (status->announced != old->announced ||
	    memcmp(status->firmware, old->firmware, sizeof(old->firmware)) ||
	    memcmp(status->hardware, old->hardware, sizeof(old->hardware)))
		what |= RUXONE_CHANGED_FIRMWARE_VERSION;
	if (status->battery_type != old->battery_type)
		what |= RUXONE_CHANGED_BATTERY_TYPE;
	if (status->serial_state != old->serial_state)
		what |= RUXONE_CHANGED_SERIAL;
	if (status->authenticated != old->authenticated)
		what |= RUXONE_CHANGED_AUTHENTICATED;
	/* It was switched on for the controller with that number. */
	if (status->serial_state != RUXONE_SERIAL_KNOWN && controller->chatpad) {
		controller->chatpad = false;
		what |= RUXONE_CHANGED_CHATPAD;
	}
	controller->status = *status;
	ruxone_notify_changed(&controller->notify, what);
}

/*
 * Keep the serial number, which is shown once the status says "known".
 * @serial is printable ASCII without a terminating NUL.
 */
void ruxone_controller_set_serial(struct ruxone_controller *controller,
				  const u8 *serial, u32 len)
{
	len = min(len, RUXONE_SERIAL_MAX);

	guard(mutex)(&controller->lock);
	/* Also if it was never seen without a number in between. */
	if (controller->chatpad && (strlen(controller->serial) != len ||
				    memcmp(controller->serial, serial, len))) {
		controller->chatpad = false;
		ruxone_notify_changed(&controller->notify,
				      RUXONE_CHANGED_CHATPAD);
	}
	memcpy(controller->serial, serial, len);
	controller->serial[len] = '\0';
}

/* The rumble settings, and the tests asked for since the last call. */
void ruxone_controller_take_rumble(struct ruxone_controller *controller,
				   struct ruxone_controller_rumble *rumble)
{
	guard(mutex)(&controller->lock);
	*rumble = controller->rumble;
	controller->rumble.test = false;
	controller->rumble.triggers = false;
}

/* Whether a Chatpad on it may type. */
bool ruxone_controller_chatpad(struct ruxone_controller *controller)
{
	guard(mutex)(&controller->lock);
	return controller->chatpad;
}

/* Whether switching off was asked for since the last call. */
bool ruxone_controller_take_disconnect(struct ruxone_controller *controller)
{
	return atomic_xchg(&controller->disconnect, 0);
}

/*
 * Remove the device, after its children. The shim must still be live (it may
 * be stopped).
 */
void ruxone_controller_free(struct ruxone_controller *controller)
{
	if (!controller)
		return;

	ruxone_notify_stop(&controller->notify);
	/* Waits for reads and writes of the files that are in progress. */
	device_unregister(&controller->dev);
}
