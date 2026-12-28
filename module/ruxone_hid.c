// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone keyboards: one HID device per Chatpad plugged into a controller, as
 * xone registers it (driver/chatpad.c). The Chatpad brings its own report
 * descriptor; the kernel's HID layer makes keys of its reports. The kernel's
 * Rust API has no HID transport abstraction that fits, so this lives in C.
 *
 * Unlike xone's it is on the virtual bus, so that no driver made for USB
 * devices takes it. What is typed is never logged here.
 */
#include <linux/hid.h>
#include <linux/slab.h>
#include <linux/usb.h>

#include "ruxone_shim.h"

/* The HID layer fills short reports up to this size in our buffer. */
#define RUXONE_HID_BUFFER	4096

struct ruxone_hid {
	struct hid_device *hdev;
	u8 *buffer;
	u32 descriptor_len;
	u8 descriptor[] __counted_by(descriptor_len);
};

static int ruxone_hid_parse(struct hid_device *hdev)
{
	struct ruxone_hid *hid = hdev->driver_data;

	return hid_parse_report(hdev, hid->descriptor, hid->descriptor_len);
}

static int ruxone_hid_start(struct hid_device *hdev)
{
	return 0;
}

static void ruxone_hid_stop(struct hid_device *hdev)
{
}

static int ruxone_hid_open(struct hid_device *hdev)
{
	return 0;
}

static void ruxone_hid_close(struct hid_device *hdev)
{
}

/* Nothing can be read; what is set (keyboard LEDs) is ignored, as in xone. */
static int ruxone_hid_raw_request(struct hid_device *hdev,
				  unsigned char reportnum, u8 *buf, size_t len,
				  unsigned char rtype, int reqtype)
{
	return reqtype == HID_REQ_SET_REPORT ? len : -EIO;
}

static const struct hid_ll_driver ruxone_hid_driver = {
	.parse = ruxone_hid_parse,
	.start = ruxone_hid_start,
	.stop = ruxone_hid_stop,
	.open = ruxone_hid_open,
	.close = ruxone_hid_close,
	.raw_request = ruxone_hid_raw_request,
	.max_buffer_size = RUXONE_HID_BUFFER,
};

/*
 * Register the keyboard of accessory @accessory of GIP client @client.
 * @descriptor is copied. Process context. Success does not mean that a HID
 * driver took the device: the HID layer logs a descriptor it cannot use.
 */
int ruxone_hid_new(struct ruxone_shim *shim,
		   struct ruxone_controller *controller, u8 client,
		   u8 accessory, const char *name,
		   const struct ruxone_hid_id *id, const u8 *descriptor,
		   u32 descriptor_len, struct ruxone_hid **out)
{
	struct usb_interface *intf;
	struct hid_device *hdev;
	struct ruxone_hid *hid;
	int len;
	int err;

	if (!shim || !controller || !name || !id || !descriptor ||
	    !descriptor_len || !out)
		return -EINVAL;

	hid = kzalloc_flex(*hid, descriptor, descriptor_len, GFP_KERNEL);
	if (!hid)
		return -ENOMEM;
	hid->descriptor_len = descriptor_len;
	memcpy(hid->descriptor, descriptor, descriptor_len);
	hid->buffer = kzalloc(RUXONE_HID_BUFFER, GFP_KERNEL);
	if (!hid->buffer) {
		err = -ENOMEM;
		goto err_free;
	}

	hdev = hid_allocate_device();
	if (IS_ERR(hdev)) {
		err = PTR_ERR(hdev);
		goto err_free;
	}
	hid->hdev = hdev;

	intf = ruxone_shim_interface(shim);
	len = usb_make_path(interface_to_usbdev(intf), hdev->phys,
			    sizeof(hdev->phys));
	if (len >= 0 && len < sizeof(hdev->phys))
		snprintf(hdev->phys + len, sizeof(hdev->phys) - len,
			 "/client%u/accessory%u", client, accessory);
	strscpy(hdev->name, name, sizeof(hdev->name));
	hdev->bus = BUS_VIRTUAL;
	hdev->vendor = id->vendor;
	hdev->product = id->product;
	hdev->version = id->version;
	hdev->country = id->country;
	hdev->driver_data = hid;
	hdev->ll_driver = &ruxone_hid_driver;
	hdev->dev.parent = ruxone_controller_device(controller);

	err = hid_add_device(hdev);
	if (err)
		goto err_destroy;
	*out = hid;
	return 0;

err_destroy:
	hid_destroy_device(hdev);
err_free:
	kfree(hid->buffer);
	kfree(hid);
	return err;
}

/* An input report as the Chatpad sent it. Process context, one at a time. */
void ruxone_hid_report(struct ruxone_hid *hid, const u8 *data, u32 len)
{
	if (!len || len > RUXONE_HID_BUFFER)
		return;
	memcpy(hid->buffer, data, len);
	hid_safe_input_report(hid->hdev, HID_INPUT_REPORT, hid->buffer,
			      RUXONE_HID_BUFFER, len, 1);
	memzero_explicit(hid->buffer, len);
}

/* Unregister and free; the HID layer releases the keys held. */
void ruxone_hid_free(struct ruxone_hid *hid)
{
	if (!hid)
		return;

	hid_destroy_device(hid->hdev);
	kfree_sensitive(hid->buffer);
	kfree(hid);
}
