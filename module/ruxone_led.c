// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone Guide lights: one LED class device per gamepad, as xone registers
 * them (driver/common.c), with a "mode" attribute for the controller's own
 * blink modes. The kernel's Rust API has no LED abstraction yet, so this
 * lives in C; the messages and their timing are decided in Rust (light.rs).
 *
 * The LED core may set the brightness in atomic context (triggers). Like the
 * force-feedback callback, setting only stores the wanted light and kicks
 * the event work, which takes it with ruxone_led_take().
 */
#include <linux/device.h>
#include <linux/leds.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/timer.h>
#include <linux/usb.h>
#include <linux/workqueue.h>

#include "ruxone_shim.h"

#define RUXONE_LED_MAX 47
/* Brightness the controller gets at connect. */
#define RUXONE_LED_DEFAULT 20

struct ruxone_led {
	struct led_classdev cdev;
	/* Protects the fields below; taken in atomic context. */
	spinlock_t lock;
	/* NULL once the LED is being removed. */
	struct ruxone_shim *shim;
	u8 mode;
	u8 brightness;
	bool pending;
	char name[40];
};

static const char * const ruxone_led_names[] = {
	"off", "solid", "fast-blink", "slow-blink", "charging-blink", "ramp",
};

/* The GIP mode of each name. */
static const u8 ruxone_led_modes[] = {
	RUXONE_LED_OFF, RUXONE_LED_SOLID, RUXONE_LED_FAST_BLINK,
	RUXONE_LED_SLOW_BLINK, RUXONE_LED_CHARGING_BLINK, RUXONE_LED_RAMP,
};

static_assert(ARRAY_SIZE(ruxone_led_names) == ARRAY_SIZE(ruxone_led_modes));

static void ruxone_led_want(struct ruxone_led *led, u8 mode, u8 brightness)
{
	unsigned long flags;

	spin_lock_irqsave(&led->lock, flags);
	if (led->shim) {
		led->mode = mode;
		led->brightness = brightness;
		led->pending = true;
		ruxone_shim_kick(led->shim);
	}
	spin_unlock_irqrestore(&led->lock, flags);
}

static void ruxone_led_set(struct led_classdev *cdev,
			   enum led_brightness brightness)
{
	struct ruxone_led *led = container_of(cdev, struct ruxone_led, cdev);

	ruxone_led_want(led, brightness ? RUXONE_LED_SOLID : RUXONE_LED_OFF,
			min_t(unsigned int, brightness, RUXONE_LED_MAX));
}

static ssize_t mode_show(struct device *dev, struct device_attribute *attr,
			 char *buf)
{
	struct led_classdev *cdev = dev_get_drvdata(dev);
	struct ruxone_led *led = container_of(cdev, struct ruxone_led, cdev);
	u8 mode = READ_ONCE(led->mode);
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ruxone_led_modes); i++)
		if (ruxone_led_modes[i] == mode)
			return sysfs_emit(buf, "%s\n", ruxone_led_names[i]);
	return -EIO;
}

/* A mode other than off keeps the brightness; a dark light gets the default. */
static ssize_t mode_store(struct device *dev, struct device_attribute *attr,
			  const char *buf, size_t count)
{
	struct led_classdev *cdev = dev_get_drvdata(dev);
	struct ruxone_led *led = container_of(cdev, struct ruxone_led, cdev);
	unsigned int brightness;
	int i;

	i = sysfs_match_string(ruxone_led_names, buf);
	if (i < 0)
		return i;

	mutex_lock(&cdev->led_access);
	if (led_sysfs_is_disabled(cdev)) {
		mutex_unlock(&cdev->led_access);
		return -EBUSY;
	}
	brightness = cdev->brightness;
	/* As writing brightness 0 does: the user takes over from a trigger. */
	led_trigger_remove(cdev);
	/*
	 * Blink delays written meanwhile can leave the blink timer running
	 * or the LED core's "off" waiting in its work: end both first.
	 */
	timer_delete_sync(&cdev->blink_timer);
	flush_work(&cdev->set_brightness_work);
	if (ruxone_led_modes[i] == RUXONE_LED_OFF) {
		led_set_brightness(cdev, LED_OFF);
	} else {
		if (!brightness)
			brightness = RUXONE_LED_DEFAULT;
		cdev->brightness = brightness;
		ruxone_led_want(led, ruxone_led_modes[i], brightness);
	}
	mutex_unlock(&cdev->led_access);
	return count;
}
static DEVICE_ATTR_RW(mode);

static struct attribute *ruxone_led_attrs[] = {
	&dev_attr_mode.attr,
	NULL,
};
ATTRIBUTE_GROUPS(ruxone_led);

/* Register the light of GIP client @client, lit as at connect. */
int ruxone_led_new(struct ruxone_shim *shim,
		   struct ruxone_controller *controller, u8 client,
		   struct ruxone_led **out)
{
	struct usb_interface *intf;
	struct ruxone_led *led;
	int err;

	if (!shim || !controller || !out)
		return -EINVAL;

	led = kzalloc_obj(*led, GFP_KERNEL);
	if (!led)
		return -ENOMEM;

	intf = ruxone_shim_interface(shim);
	snprintf(led->name, sizeof(led->name), "ruxone-rx%dgip%u:white:status",
		 ruxone_shim_index(shim), client);
	spin_lock_init(&led->lock);
	led->shim = shim;
	led->mode = RUXONE_LED_SOLID;
	led->brightness = RUXONE_LED_DEFAULT;
	led->cdev.name = led->name;
	led->cdev.max_brightness = RUXONE_LED_MAX;
	led->cdev.brightness = RUXONE_LED_DEFAULT;
	led->cdev.brightness_set = ruxone_led_set;
	led->cdev.groups = ruxone_led_groups;
	/* Removing the device leaves the light as it is. */
	led->cdev.flags = LED_RETAIN_AT_SHUTDOWN;

	err = led_classdev_register(ruxone_controller_device(controller),
				    &led->cdev);
	if (err) {
		kfree(led);
		return err;
	}

	dev_info_ratelimited(&intf->dev, "client %u: Guide light %s registered\n", client,
			     led->name);
	*out = led;
	return 0;
}

/* The light asked for since the last call; false if nothing new. */
bool ruxone_led_take(struct ruxone_led *led, u8 *mode, u8 *brightness)
{
	unsigned long flags;
	bool pending;

	spin_lock_irqsave(&led->lock, flags);
	pending = led->pending;
	*mode = led->mode;
	*brightness = led->brightness;
	led->pending = false;
	spin_unlock_irqrestore(&led->lock, flags);
	return pending;
}

/* Unregister and free. The shim must still be live (it may be stopped). */
void ruxone_led_free(struct ruxone_led *led)
{
	unsigned long flags;

	if (!led)
		return;

	/*
	 * The LED core still takes sysfs writes while it unregisters: a
	 * trigger set then would keep its blink timer running in freed
	 * memory. Refuse them first; this also waits for one in progress.
	 */
	mutex_lock(&led->cdev.led_access);
	led_sysfs_disable(&led->cdev);
	mutex_unlock(&led->cdev.led_access);

	/* A trigger turns the light off as it is removed: ignore that. */
	spin_lock_irqsave(&led->lock, flags);
	led->shim = NULL;
	spin_unlock_irqrestore(&led->lock, flags);
	led_classdev_unregister(&led->cdev);
	kfree(led);
}
