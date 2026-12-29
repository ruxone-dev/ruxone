// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone input devices: one Linux input device per gamepad, with
 * force-feedback rumble through the kernel's memoryless FF helper, as xone
 * registers its gamepads (driver/gamepad.c). The kernel's Rust API has no
 * input abstraction yet, so this lives in C; the capabilities, the report
 * decoding and the rumble packets are decided in Rust.
 *
 * The FF play callback runs in atomic context with the device's event lock
 * held. It only stores the combined magnitudes and kicks the event work,
 * which takes them with ruxone_input_take_rumble() and sends the packet at
 * most once per 10 ms. The FF state belongs to the memoryless helper, which
 * frees it when the input device is released; that may be after
 * ruxone_input_free() while a reader keeps the device open, so the free
 * cuts its link to the shim first.
 */
#include <linux/input.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/usb.h>

#include "ruxone_shim.h"

/* Rumble state shared with the FF play callback. */
struct ruxone_ff {
	/* Protects the fields below; taken in the FF callback (atomic). */
	spinlock_t lock;
	/* NULL once the input device is being removed. */
	struct ruxone_shim *shim;
	u16 strong;
	u16 weak;
	bool pending;
};

struct ruxone_input {
	struct input_dev *dev;
	/* Owned by the memoryless FF helper; NULL without rumble. */
	struct ruxone_ff *ff;
	char phys[64];
};

static int ruxone_input_play(struct input_dev *dev, void *data,
			     struct ff_effect *effect)
{
	struct ruxone_ff *ff = data;

	if (effect->type != FF_RUMBLE)
		return 0;

	spin_lock(&ff->lock);
	ff->strong = effect->u.rumble.strong_magnitude;
	ff->weak = effect->u.rumble.weak_magnitude;
	ff->pending = true;
	if (ff->shim)
		ruxone_shim_kick(ff->shim);
	spin_unlock(&ff->lock);
	return 0;
}

/*
 * Register an input device for GIP client @client. @name must stay valid
 * while the device exists (a string constant). Keys and axes are copied.
 */
int ruxone_input_new(struct ruxone_shim *shim,
		     struct ruxone_controller *controller, u8 client,
		     const char *name, u16 bustype, u16 vendor, u16 product, u16 version,
		     const u16 *keys, u32 nkeys,
		     const struct ruxone_input_abs *axes, u32 naxes,
		     bool rumble, struct ruxone_input **out)
{
	struct usb_interface *intf;
	struct ruxone_input *input;
	struct input_dev *dev;
	struct ruxone_ff *ff;
	int len;
	int err;
	u32 i;

	if (!shim || !controller || !name || !out || (nkeys && !keys) || (naxes && !axes))
		return -EINVAL;

	intf = ruxone_shim_interface(shim);
	input = kzalloc_obj(*input, GFP_KERNEL);
	if (!input)
		return -ENOMEM;

	dev = input_allocate_device();
	if (!dev) {
		kfree(input);
		return -ENOMEM;
	}
	input->dev = dev;

	len = usb_make_path(interface_to_usbdev(intf), input->phys,
			    sizeof(input->phys));
	if (len >= 0)
		snprintf(input->phys + len, sizeof(input->phys) - len,
			 "/client%u", client);
	dev->name = name;
	dev->phys = input->phys;
	dev->id.bustype = bustype;
	dev->id.vendor = vendor;
	dev->id.product = product;
	dev->id.version = version;
	dev->dev.parent = ruxone_controller_device(controller);

	for (i = 0; i < nkeys; i++)
		input_set_capability(dev, EV_KEY, keys[i]);
	for (i = 0; i < naxes; i++)
		input_set_abs_params(dev, axes[i].code, axes[i].minimum,
				     axes[i].maximum, axes[i].fuzz,
				     axes[i].flat);

	if (rumble) {
		ff = kzalloc_obj(*ff, GFP_KERNEL);
		if (!ff) {
			err = -ENOMEM;
			goto err_free_dev;
		}
		spin_lock_init(&ff->lock);
		ff->shim = shim;
		input_set_capability(dev, EV_FF, FF_RUMBLE);
		err = input_ff_create_memless(dev, ff, ruxone_input_play);
		if (err) {
			kfree(ff);
			goto err_free_dev;
		}
		/* The helper frees it when the device is released. */
		input->ff = ff;
	}

	err = input_register_device(dev);
	if (err)
		goto err_free_dev;

	dev_info_ratelimited(&intf->dev, "client %u: input device %s registered\n", client,
			     dev_name(&dev->dev));
	*out = input;
	return 0;

err_free_dev:
	/* Also destroys the FF state, if created. */
	input_free_device(dev);
	kfree(input);
	return err;
}

void ruxone_input_event(struct ruxone_input *input, u16 type, u16 code,
			s32 value)
{
	input_event(input->dev, type, code, value);
}

void ruxone_input_sync(struct ruxone_input *input)
{
	input_sync(input->dev);
}

/*
 * The magnitudes the FF helper asked for since the last call; false if it
 * asked for nothing new.
 */
bool ruxone_input_take_rumble(struct ruxone_input *input, u16 *strong,
			      u16 *weak)
{
	struct ruxone_ff *ff = input->ff;
	unsigned long flags;
	bool pending;

	if (!ff)
		return false;

	spin_lock_irqsave(&ff->lock, flags);
	pending = ff->pending;
	*strong = ff->strong;
	*weak = ff->weak;
	ff->pending = false;
	spin_unlock_irqrestore(&ff->lock, flags);
	return pending;
}

/* Unregister and free. The shim must still be live (it may be stopped). */
void ruxone_input_free(struct ruxone_input *input)
{
	unsigned long flags;

	if (!input)
		return;

	if (input->ff) {
		/* The FF helper may call back until the device is released. */
		spin_lock_irqsave(&input->ff->lock, flags);
		input->ff->shim = NULL;
		spin_unlock_irqrestore(&input->ff->lock, flags);
	}
	input_unregister_device(input->dev);
	kfree(input);
}
