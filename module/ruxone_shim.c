// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone C shim: kernel interfaces for the Rust part of the module.
 *
 * The kernel's Rust USB API (7.2, 7.3) covers probe and disconnect only. This
 * file carries what it lacks: vendor control transfers, synchronous bulk OUT,
 * bulk IN URBs with anchors, their recovery after errors, an event queue
 * with a work item, the notice of a system shutdown, what the receivers know
 * of each other, and the module parameters. Every IN completion is handed
 * to a Rust callback, which decides whether the URB is resubmitted, parked
 * for recovery or freed; the shim keeps no protocol state.
 */
#include <linux/atomic.h>
#include <linux/cleanup.h>
#include <linux/completion.h>
#include <linux/idr.h>
#include <linux/if_ether.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/reboot.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/suspend.h>
#include <linux/usb.h>
#include <linux/workqueue.h>

#include "ruxone_shim.h"

MODULE_VERSION("0.2.1");

#define RUXONE_IN_EPS 2
/*
 * Eight controllers that join at the same time (after a replug of the
 * receiver) send over 48 frames while the event work answers the first.
 */
#define RUXONE_QUEUE_LEN 128
/* Data frames leave the rest of the queue to the other events. */
#define RUXONE_QUEUE_DATA_MAX 112
/* Requests to pair or associate, which anybody can send, leave a smaller one. */
#define RUXONE_QUEUE_JOIN_MAX 120
/* Frames with nothing but samples, whose record only counts them. */
#define RUXONE_QUEUE_SOUND_MAX 16
/* Slots of the receiver (event.rs MAX_CLIENTS). */
#define RUXONE_CLIENTS 16
#define RUXONE_SLOW_MS 1000
/* Longest a shutdown or suspend waits for the controllers (as xone). */
#define RUXONE_POWER_OFF_MS 5000
/* A day. */
#define RUXONE_IDLE_MINUTES_MAX 1440
#define RESET_AGAIN (600 * HZ)	/* between two resets of a port */

static unsigned int channel;
module_param(channel, uint, 0444);
MODULE_PARM_DESC(channel,
		 "Operating channel (1, 6, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165); 0 (default): survey, prefer 165 while quiet");

/* Not shown to everyone: it holds radio addresses. */
static char *radio_address;
module_param(radio_address, charp, 0400);
MODULE_PARM_DESC(radio_address,
		 "Radio address for the receiver on a USB port, until the module is unloaded: PORT=ADDRESS[,PORT=ADDRESS...], for example 3-1.2=62:45:bd:xx:xx:xx; controllers must be paired again (default: each receiver's own)");

/* Below, where the receivers are known that must hear of a change. */
static int ruxone_shim_set_idle_timeout(const char *val,
					const struct kernel_param *kp);

static const struct kernel_param_ops ruxone_idle_timeout_ops = {
	.set = ruxone_shim_set_idle_timeout,
	.get = param_get_uint,
};

static unsigned int idle_timeout = 15;
module_param_cb(idle_timeout, &ruxone_idle_timeout_ops, &idle_timeout, 0644);
__MODULE_PARM_TYPE(idle_timeout, "uint");
MODULE_PARM_DESC(idle_timeout,
		 "Switch a controller off that nobody used for this many minutes (default: 15); 0: never, at most 1440. Can be changed while the module is loaded");

static bool test_events;
module_param(test_events, bool, 0444);
MODULE_PARM_DESC(test_events,
		 "Test only: once ready, handle a pair button press and an association, a repeated association and a disassociation of the locally administered address 02:00:00:00:00:01");

static uint test_gip;
module_param(test_gip, uint, 0444);
MODULE_PARM_DESC(test_gip,
		 "Test only: number of simulated controllers (0 to 8). Once ready, associate the locally administered address 02:00:00:00:00:02 (counting up for the others) and run the GIP handshake and authentication against a simulated controller in the driver (frames to the first two go to the receiver like a real client's; the answers come from the simulation); each gets an input device and sends a script of input reports at its first rumble (a stick or wheel gets none and sends one report). With one, it leaves at the rumble stop after that; with more, the first leaves at the next rumble that runs a motor and joins again once (pairing first if the window is open), and the others stay");

static char *test_pads;
module_param(test_pads, charp, 0444);
MODULE_PARM_DESC(test_pads,
		 "Test only: which controllers test_gip simulates, separated by commas: series-s, one, elite, elite2-fw4, elite2-fw5.7, elite2, adaptive, headset (one that is paired itself), stick, wheel (default: all series-s); +headset or +chatpad after one plugs that in (+chatpad types only once 1 was written to the controller's chatpad file)");

static uint test_busy;
module_param(test_busy, uint, 0444);
MODULE_PARM_DESC(test_busy,
		 "Test only: take the operating channel as this busy (percent, 1 to 100) instead of measuring it, so that the receiver moves to another channel (only with channel=0 and a controller, or test_gip)");

static int test_in_error;
module_param(test_in_error, int, 0444);
MODULE_PARM_DESC(test_in_error,
		 "Test only: once ready, end every bulk IN URB once with this errno (71: EPROTO, 32: EPIPE)");

static uint test_start_errors;
module_param(test_start_errors, uint, 0444);
MODULE_PARM_DESC(test_start_errors,
		 "Test only: let this many starts of a receiver fail once its radio is on");

static bool test_auth_fail;
module_param(test_auth_fail, bool, 0444);
MODULE_PARM_DESC(test_auth_fail,
		 "Test only: let the authentication of every controller fail");

static bool test_wake;
module_param(test_wake, bool, 0444);
MODULE_PARM_DESC(test_wake,
		 "Test only: before suspend, arm the receiver for waking the system even if its USB wakeup is off or missing");

/* One queued event: its record and, for a data frame, the body. */
struct ruxone_record {
	u32 len;
	u8 data[RUXONE_RECORD_MAX];
};

/* One bulk IN endpoint. */
struct ruxone_in {
	struct ruxone_shim *shim;
	/* Endpoint address; 0 while the slot is unused. */
	u8 ep;
	struct usb_anchor active;
	/* URBs kept for resubmission from task context. */
	struct usb_anchor parked;
	/* URBs allocated and not yet freed (active, completing or parked). */
	atomic_t alive;
	atomic_t parked_n;
	atomic_t recoveries;
	atomic_t halts_cleared;
	/* A parked URB ended with -EPIPE: clear the halt before resubmitting. */
	atomic_t stalled;
	/* Status reported for URBs killed by an error injection, or 0. */
	int inject;
	/* While set, killed URBs are parked without asking Rust. */
	bool resetting;
	/* While set, parking does not schedule the recovery. */
	bool hold;
	struct delayed_work recover;
};

/* Receiver numbers, the lowest free one each. */
static DEFINE_IDA(ruxone_receivers);

/* The bound receivers, for what they must know of each other. */
static LIST_HEAD(ruxone_bound);
/* Protects the list and the fields of its entries named below. */
static DEFINE_MUTEX(ruxone_bound_lock);

struct ruxone_shim {
	struct usb_interface *intf;
	/* This receiver's number while it is bound, then -1. */
	int index;
	/* Entry in ruxone_bound; its lock protects the three fields below. */
	struct list_head bound;
	/* Channels in use: bits defined by the Rust side (channel_bit()). */
	u16 channels;
	bool address_known;
	u8 address[ETH_ALEN];
	/* Its status files while it is bound, then NULL. */
	struct ruxone_receiver *receiver;
	struct usb_device *udev;
	const void *ctx;
	ruxone_rx_fn rx;
	ruxone_work_fn work;
	struct ruxone_in in[RUXONE_IN_EPS];
	/*
	 * Protects the event queue, events_on, going and the stopping
	 * transition.
	 */
	spinlock_t lock;
	struct ruxone_record *queue;
	unsigned int head;
	unsigned int count;
	u32 dropped;
	bool events_on;
	bool stopping;
	struct delayed_work event_work;
	/* Before power-off and sleep the event work switches controllers off. */
	struct notifier_block reboot;
	struct notifier_block sleep;
	bool reboot_on;
	bool sleep_on;
	enum ruxone_going going;
	struct completion controllers_off;
	/* Headset sound per client (ruxone_sound.c). */
	struct ruxone_sound __rcu *sound[RUXONE_CLIENTS];
};

static void ruxone_shim_recover(struct work_struct *work);
static void ruxone_shim_event_work(struct work_struct *work);
static int ruxone_shim_reboot(struct notifier_block *nb, unsigned long action,
			      void *cmd);
static int ruxone_shim_sleep(struct notifier_block *nb, unsigned long action,
			     void *unused);

/*
 * The start that resets a receiver's USB port just now. Only that reset leaves
 * the driver bound; for any other one the USB core unbinds it and probes it
 * again.
 */
static struct task_struct *ruxone_shim_resetter;

static int ruxone_shim_pre_reset(struct usb_interface *intf)
{
	return READ_ONCE(ruxone_shim_resetter) != current;
}

static int ruxone_shim_post_reset(struct usb_interface *intf)
{
	return 0;
}

/*
 * Keep the endpoints enabled through an unbind (rmmod, sysfs unbind), as
 * xone does, so that disconnect can still stop the controllers' motors;
 * disconnect ends every URB itself (ruxone_shim_stop()). After an unplug
 * the USB core disables them anyway. The Rust USB registration offers no
 * way to set the flag before the driver is registered, so the first probe
 * sets it, once: no interface of this driver is bound before that, so no
 * unbind reads it meanwhile, and the mutex makes later probes return only
 * after the write.
 */
static void ruxone_shim_soft_unbind(struct usb_interface *intf)
{
	static DEFINE_MUTEX(lock);
	static bool done;
	struct usb_driver *drv;

	mutex_lock(&lock);
	if (!done && intf->dev.driver) {
		/* The driver structure is this module's own, not read-only. */
		drv = (struct usb_driver *)to_usb_driver(intf->dev.driver);
		drv->soft_unbind = 1;
		drv->pre_reset = ruxone_shim_pre_reset;
		drv->post_reset = ruxone_shim_post_reset;
		done = true;
	}
	mutex_unlock(&lock);
}

/* The receiver's USB product ID. */
u16 ruxone_shim_product(struct usb_interface *intf)
{
	return le16_to_cpu(interface_to_usbdev(intf)->descriptor.idProduct);
}

int ruxone_shim_new(struct usb_interface *intf, const void *ctx,
		    ruxone_rx_fn rx, ruxone_work_fn work,
		    struct ruxone_shim **out)
{
	struct ruxone_shim *shim;
	unsigned int i;
	int err;

	if (!intf || !rx || !work || !out)
		return -EINVAL;

	shim = kzalloc_obj(*shim, GFP_KERNEL);
	if (!shim)
		return -ENOMEM;
	shim->queue = kvcalloc(RUXONE_QUEUE_LEN, sizeof(*shim->queue),
			       GFP_KERNEL);
	if (!shim->queue) {
		kfree(shim);
		return -ENOMEM;
	}
	shim->index = ida_alloc(&ruxone_receivers, GFP_KERNEL);
	if (shim->index < 0) {
		err = shim->index;
		kvfree(shim->queue);
		kfree(shim);
		return err;
	}

	ruxone_shim_soft_unbind(intf);

	shim->intf = intf;
	shim->udev = interface_to_usbdev(intf);
	shim->ctx = ctx;
	shim->rx = rx;
	shim->work = work;
	spin_lock_init(&shim->lock);
	INIT_DELAYED_WORK(&shim->event_work, ruxone_shim_event_work);
	init_completion(&shim->controllers_off);
	shim->reboot.notifier_call = ruxone_shim_reboot;
	shim->sleep.notifier_call = ruxone_shim_sleep;
	for (i = 0; i < RUXONE_IN_EPS; i++) {
		shim->in[i].shim = shim;
		init_usb_anchor(&shim->in[i].active);
		init_usb_anchor(&shim->in[i].parked);
		INIT_DELAYED_WORK(&shim->in[i].recover, ruxone_shim_recover);
	}
	err = ruxone_receiver_new(shim, &shim->receiver);
	if (err) {
		ida_free(&ruxone_receivers, shim->index);
		kvfree(shim->queue);
		kfree(shim);
		return err;
	}
	scoped_guard(mutex, &ruxone_bound_lock)
		list_add_tail(&shim->bound, &ruxone_bound);
	*out = shim;
	return 0;
}

/* Channels that the other receivers use. Call with ruxone_bound_lock held. */
static u16 ruxone_shim_elsewhere(struct ruxone_shim *shim)
{
	struct ruxone_shim *other;
	u16 channels = 0;

	lockdep_assert_held(&ruxone_bound_lock);
	list_for_each_entry(other, &ruxone_bound, bound)
		if (other != shim)
			channels |= other->channels;
	return channels;
}

/* The channels that the other receivers use or are moving to. */
u16 ruxone_shim_channels_elsewhere(struct ruxone_shim *shim)
{
	guard(mutex)(&ruxone_bound_lock);
	return ruxone_shim_elsewhere(shim);
}

/*
 * This receiver uses other channels now: the others look at what they
 * advertise. Call with ruxone_bound_lock held.
 */
static void ruxone_shim_tell_others(struct ruxone_shim *shim)
{
	struct ruxone_shim *other;

	lockdep_assert_held(&ruxone_bound_lock);
	list_for_each_entry(other, &ruxone_bound, bound)
		if (other != shim)
			ruxone_shim_kick(other);
}

/* idle_timeout was given or written: every receiver looks at its controllers. */
static int ruxone_shim_set_idle_timeout(const char *val,
					const struct kernel_param *kp)
{
	struct ruxone_shim *shim;
	int err;

	err = param_set_uint_minmax(val, kp, 0, RUXONE_IDLE_MINUTES_MAX);
	/* A typo in /etc/modprobe.d must not leave every controller dead. */
	if (err && THIS_MODULE->state != MODULE_STATE_LIVE) {
		pr_warn("ruxone: idle_timeout must be 0 to %u minutes; it stays at %u\n",
			RUXONE_IDLE_MINUTES_MAX, *(unsigned int *)kp->arg);
		return 0;
	}
	if (err)
		return err;
	guard(mutex)(&ruxone_bound_lock);
	list_for_each_entry(shim, &ruxone_bound, bound)
		ruxone_shim_kick(shim);
	return 0;
}

/*
 * From now on this receiver uses @channels, unless another one uses any of
 * them that is not in @seen (what ruxone_shim_channels_elsewhere() returned
 * when they were chosen): then false, and nothing changes.
 */
bool ruxone_shim_take_channels(struct ruxone_shim *shim, u16 channels, u16 seen)
{
	guard(mutex)(&ruxone_bound_lock);
	if (ruxone_shim_elsewhere(shim) & ~seen & channels)
		return false;
	if (shim->channels == channels)
		return true;
	shim->channels = channels;
	ruxone_shim_tell_others(shim);
	return true;
}

/*
 * This receiver's radio uses @address. Returns the number of another bound
 * receiver with the same one, or -1.
 */
int ruxone_shim_set_address(struct ruxone_shim *shim, const u8 *address)
{
	struct ruxone_shim *other;

	guard(mutex)(&ruxone_bound_lock);
	memcpy(shim->address, address, ETH_ALEN);
	shim->address_known = true;
	list_for_each_entry(other, &ruxone_bound, bound)
		if (other != shim && other->address_known &&
		    !memcmp(other->address, address, ETH_ALEN))
			return other->index;
	return -1;
}

/* The radio is off again: no controller finds it at its address. */
void ruxone_shim_clear_address(struct ruxone_shim *shim)
{
	guard(mutex)(&ruxone_bound_lock);
	shim->address_known = false;
}

/* The USB port the receiver is plugged into, such as "3-1.2". */
const char *ruxone_shim_port(struct ruxone_shim *shim)
{
	return dev_name(&shim->udev->dev);
}

/* Vendor device request, device to host. Returns 0 or a negative errno. */
int ruxone_shim_control_in(struct ruxone_shim *shim, u8 request, u16 value,
			   u16 index, u8 *data, u16 len, u32 timeout_ms)
{
	if (!len)
		return -EINVAL;

	return usb_control_msg_recv(shim->udev, 0, request,
				    USB_DIR_IN | USB_TYPE_VENDOR |
				    USB_RECIP_DEVICE,
				    value, index, data, len, timeout_ms,
				    GFP_KERNEL);
}

/* Vendor device request, host to device; @len may be 0. */
int ruxone_shim_control_out(struct ruxone_shim *shim, u8 request, u16 value,
			    u16 index, const u8 *data, u16 len,
			    u32 timeout_ms)
{
	int err;

	if (!len) {
		err = usb_control_msg(shim->udev, usb_sndctrlpipe(shim->udev, 0),
				      request,
				      USB_DIR_OUT | USB_TYPE_VENDOR |
				      USB_RECIP_DEVICE,
				      value, index, NULL, 0, timeout_ms);
		return err < 0 ? err : 0;
	}

	return usb_control_msg_send(shim->udev, 0, request,
				    USB_DIR_OUT | USB_TYPE_VENDOR |
				    USB_RECIP_DEVICE,
				    value, index, data, len, timeout_ms,
				    GFP_KERNEL);
}

/* Synchronous bulk OUT of exactly @len bytes. */
int ruxone_shim_bulk_out(struct ruxone_shim *shim, u8 ep, const u8 *data,
			 u32 len, u32 timeout_ms)
{
	const u8 eps[] = { ep, 0 };
	int actual = 0;
	void *buf;
	int err;

	if ((ep & USB_DIR_IN) || !len || len > INT_MAX ||
	    !usb_check_bulk_endpoints(shim->intf, eps))
		return -EINVAL;

	buf = kmemdup(data, len, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	err = usb_bulk_msg(shim->udev, usb_sndbulkpipe(shim->udev, ep), buf,
			   len, &actual, timeout_ms);
	/* The data may be a link key (see the Rust key install). */
	kfree_sensitive(buf);
	if (err)
		return err;

	return actual == len ? 0 : -EIO;
}

static u32 ruxone_shim_classify(int status)
{
	switch (status) {
	case 0:
		return RUXONE_RX_OK;
	case -ENOENT:
	case -ECONNRESET:
	case -ESHUTDOWN:
	case -ENODEV:
		return RUXONE_RX_GONE;
	case -EPROTO:
	case -EILSEQ:
	case -ETIME:
	case -EPIPE:
		return RUXONE_RX_FATAL;
	default:
		return RUXONE_RX_OTHER;
	}
}

static struct ruxone_in *ruxone_shim_in(struct ruxone_shim *shim, u8 ep)
{
	unsigned int i;

	for (i = 0; i < RUXONE_IN_EPS; i++)
		if (shim->in[i].ep == ep)
			return &shim->in[i];
	return NULL;
}

/* Keep @urb for a resubmission from task context after @delay_ms. */
static void ruxone_shim_park(struct ruxone_in *in, struct urb *urb,
			     unsigned int delay_ms)
{
	/* Count first: the recovery may take the URB as soon as it is anchored. */
	atomic_inc(&in->parked_n);
	usb_anchor_urb(urb, &in->parked);
	if (READ_ONCE(in->shim->stopping) || READ_ONCE(in->hold))
		return;
	/* An immediate request overrides a pending slow one, not vice versa. */
	if (!delay_ms)
		mod_delayed_work(system_percpu_wq, &in->recover, 0);
	else
		queue_delayed_work(system_percpu_wq, &in->recover,
				   msecs_to_jiffies(delay_ms));
}

static void ruxone_shim_in_complete(struct urb *urb)
{
	struct ruxone_in *in = urb->context;
	struct ruxone_shim *shim = in->shim;
	int status = urb->status;
	int inject = READ_ONCE(in->inject);
	u32 len = 0;
	u32 act;
	int err;

	if (READ_ONCE(shim->stopping))
		goto drop;

	if (status == -ENOENT && inject) {
		status = inject;
	} else if (status == -ENOENT && READ_ONCE(in->resetting)) {
		ruxone_shim_park(in, urb, 0);
		return;
	}

	if (!status)
		len = urb->actual_length;
	act = shim->rx(shim->ctx, shim, in->ep, ruxone_shim_classify(status),
		       status, urb->transfer_buffer, len);

	if (act & RUXONE_RX_RESUBMIT) {
		usb_anchor_urb(urb, &in->active);
		err = usb_submit_urb(urb, GFP_ATOMIC);
		if (!err)
			return;
		usb_unanchor_urb(urb);
		if (err == -ENODEV || READ_ONCE(shim->stopping))
			goto drop;
		/* Refused (e.g. during a kill): try again from task context. */
		act |= RUXONE_RX_PARK;
	}

	if (act & RUXONE_RX_PARK) {
		if (status == -EPIPE)
			atomic_set(&in->stalled, 1);
		ruxone_shim_park(in, urb,
				 act & RUXONE_RX_SLOW ? RUXONE_SLOW_MS : 0);
		return;
	}

drop:
	/* The USB core frees the URB and its buffer after this returns. */
	atomic_dec(&in->alive);
}

/*
 * Recovery of one endpoint in task context: after a stall, stop the
 * endpoint's other URBs and clear the halt; then resubmit every parked URB.
 * A refused resubmission is retried after RUXONE_SLOW_MS for as long as the
 * receiver is bound.
 */
static void ruxone_shim_recover(struct work_struct *work)
{
	struct ruxone_in *in = container_of(to_delayed_work(work),
					    struct ruxone_in, recover);
	struct ruxone_shim *shim = in->shim;
	struct urb *urb;
	int batch;
	int err;

	if (READ_ONCE(shim->stopping))
		return;

	atomic_inc(&in->recoveries);
	if (atomic_xchg(&in->stalled, 0)) {
		WRITE_ONCE(in->resetting, true);
		usb_kill_anchored_urbs(&in->active);
		err = usb_clear_halt(shim->udev,
				     usb_rcvbulkpipe(shim->udev, in->ep));
		WRITE_ONCE(in->resetting, false);
		if (err)
			dev_warn_ratelimited(&shim->intf->dev,
					     "IN %#04x: clearing the halt failed (%d)\n",
					     in->ep, err);
		else
			atomic_inc(&in->halts_cleared);
	}

	/*
	 * Only the URBs parked now: one that fails again while this runs waits
	 * for the next run and its delay.
	 */
	batch = atomic_read(&in->parked_n);
	while (batch-- > 0 && (urb = usb_get_from_anchor(&in->parked))) {
		atomic_dec(&in->parked_n);
		usb_anchor_urb(urb, &in->active);
		err = usb_submit_urb(urb, GFP_KERNEL);
		if (!err) {
			/* The anchor holds the reference while in flight. */
			usb_free_urb(urb);
			continue;
		}
		usb_unanchor_urb(urb);
		if (err == -ENODEV || READ_ONCE(shim->stopping)) {
			atomic_dec(&in->alive);
			usb_free_urb(urb);
			continue;
		}
		ruxone_shim_park(in, urb, RUXONE_SLOW_MS);
		usb_free_urb(urb);
		break;
	}
}

/* Submit @count bulk IN URBs of @buf_len bytes on @ep. */
int ruxone_shim_start_in(struct ruxone_shim *shim, u8 ep, u32 buf_len,
			 u32 count)
{
	const u8 eps[] = { ep, 0 };
	struct ruxone_in *in;
	struct urb *urb;
	void *buf;
	u32 i;
	int err;

	if (!(ep & USB_DIR_IN) || !buf_len || buf_len > INT_MAX ||
	    !usb_check_bulk_endpoints(shim->intf, eps))
		return -EINVAL;

	in = ruxone_shim_in(shim, ep);
	if (!in) {
		in = ruxone_shim_in(shim, 0);
		if (!in)
			return -ENOSPC;
		in->ep = ep;
	}

	for (i = 0; i < count; i++) {
		urb = usb_alloc_urb(0, GFP_KERNEL);
		if (!urb)
			return -ENOMEM;

		/*
		 * Those for WLAN frames need 64 KiB in one piece. Without the
		 * flag the kernel gives up on that quickly when memory is
		 * fragmented.
		 */
		buf = kmalloc(buf_len, GFP_KERNEL | __GFP_RETRY_MAYFAIL);
		if (!buf) {
			usb_free_urb(urb);
			return -ENOMEM;
		}

		usb_fill_bulk_urb(urb, shim->udev,
				  usb_rcvbulkpipe(shim->udev, ep), buf, buf_len,
				  ruxone_shim_in_complete, in);
		urb->transfer_flags |= URB_FREE_BUFFER;

		usb_anchor_urb(urb, &in->active);
		atomic_inc(&in->alive);
		err = usb_submit_urb(urb, GFP_KERNEL);
		if (err) {
			usb_unanchor_urb(urb);
			atomic_dec(&in->alive);
		}
		/* The anchor holds the reference while the URB is in flight. */
		usb_free_urb(urb);
		if (err)
			return err;
	}

	return 0;
}

static u32 ruxone_shim_sum(struct ruxone_shim *shim, u8 ep,
			   u32 (*get)(struct ruxone_in *in))
{
	struct ruxone_in *in;
	unsigned int i;
	u32 n = 0;

	if (ep) {
		in = ruxone_shim_in(shim, ep);
		return in ? get(in) : 0;
	}
	for (i = 0; i < RUXONE_IN_EPS; i++)
		if (shim->in[i].ep)
			n += get(&shim->in[i]);
	return n;
}

static u32 ruxone_in_flight(struct ruxone_in *in)
{
	int n = atomic_read(&in->alive) - atomic_read(&in->parked_n);

	return n > 0 ? n : 0;
}

static u32 ruxone_in_parked(struct ruxone_in *in)
{
	return atomic_read(&in->parked_n);
}

static u32 ruxone_in_recoveries(struct ruxone_in *in)
{
	return atomic_read(&in->recoveries);
}

static u32 ruxone_in_halts_cleared(struct ruxone_in *in)
{
	return atomic_read(&in->halts_cleared);
}

/*
 * IN URBs submitted or completing on @ep (0: all endpoints), parked ones
 * not counted. 0 while bound means the endpoint is not read.
 */
u32 ruxone_shim_in_flight(struct ruxone_shim *shim, u8 ep)
{
	return ruxone_shim_sum(shim, ep, ruxone_in_flight);
}

u32 ruxone_shim_in_parked(struct ruxone_shim *shim, u8 ep)
{
	return ruxone_shim_sum(shim, ep, ruxone_in_parked);
}

u32 ruxone_shim_in_recoveries(struct ruxone_shim *shim, u8 ep)
{
	return ruxone_shim_sum(shim, ep, ruxone_in_recoveries);
}

u32 ruxone_shim_in_halts_cleared(struct ruxone_shim *shim, u8 ep)
{
	return ruxone_shim_sum(shim, ep, ruxone_in_halts_cleared);
}

/* Free the URBs parked on @in; no completion or recovery may park more. */
static void ruxone_shim_free_parked(struct ruxone_in *in)
{
	struct urb *urb;

	while ((urb = usb_get_from_anchor(&in->parked))) {
		atomic_dec(&in->parked_n);
		atomic_dec(&in->alive);
		usb_free_urb(urb);
	}
}

/*
 * Stop reading: cancel the recovery, kill and free every IN URB, parked ones
 * included. ruxone_shim_start_in() may follow.
 */
void ruxone_shim_kill_in(struct ruxone_shim *shim)
{
	struct ruxone_in *in;
	unsigned int i;

	for (i = 0; i < RUXONE_IN_EPS; i++) {
		in = &shim->in[i];
		WRITE_ONCE(in->hold, true);
		cancel_delayed_work_sync(&in->recover);
		usb_kill_anchored_urbs(&in->active);
		/*
		 * A completion that ran before it saw hold may have queued the
		 * recovery again, which may have resubmitted a parked URB. No
		 * completion runs now, so this time nothing queues it.
		 */
		cancel_delayed_work_sync(&in->recover);
		usb_kill_anchored_urbs(&in->active);
		ruxone_shim_free_parked(in);
		atomic_set(&in->stalled, 0);
		WRITE_ONCE(in->hold, false);
	}
}

/*
 * Test only: end every active IN URB once with @err (negative errno) as its
 * status, as if the transfer had failed; the completion policy and the
 * recovery then run as for a real error.
 */
void ruxone_shim_inject_in_error(struct ruxone_shim *shim, int err)
{
	struct ruxone_in *in;
	unsigned int i;

	for (i = 0; i < RUXONE_IN_EPS; i++) {
		in = &shim->in[i];
		if (!in->ep)
			continue;
		WRITE_ONCE(in->hold, true);
		WRITE_ONCE(in->inject, err);
		usb_kill_anchored_urbs(&in->active);
		WRITE_ONCE(in->inject, 0);
		WRITE_ONCE(in->hold, false);
		if (!READ_ONCE(shim->stopping))
			queue_delayed_work(system_percpu_wq, &in->recover, 0);
	}
}

/*
 * Queue one event record (RUXONE_EVENT_LEN bytes) and @body_len bytes of
 * body (a data frame's, at most RUXONE_BODY_MAX) for the event work. May
 * be called from completion context. False if the queue is full (for a data
 * frame: RUXONE_QUEUE_DATA_MAX, for a request to pair or associate:
 * RUXONE_QUEUE_JOIN_MAX, so that neither pushes out an event that nobody
 * repeats, such as a lost client), the body too long or the shim is
 * stopping. A data frame without a body was nothing but samples, which are
 * delivered already: it only counts the frame, and is no loss.
 */
bool ruxone_shim_push(struct ruxone_shim *shim, const u8 *rec,
		      const u8 *body, u32 body_len)
{
	struct ruxone_record *slot;
	bool data = rec[0] == RUXONE_EVENT_DATA;
	bool join = rec[0] == RUXONE_EVENT_ASSOCIATION ||
		    rec[0] == RUXONE_EVENT_PAIR_REQUEST;
	unsigned int room = join ? RUXONE_QUEUE_JOIN_MAX :
			    !data ? RUXONE_QUEUE_LEN :
			    body_len ? RUXONE_QUEUE_DATA_MAX :
				       RUXONE_QUEUE_SOUND_MAX;
	unsigned long flags;
	bool queued = false;

	if (body_len > RUXONE_BODY_MAX)
		return false;

	spin_lock_irqsave(&shim->lock, flags);
	if (!shim->stopping) {
		if (shim->count < room) {
			slot = &shim->queue[(shim->head + shim->count) %
					    RUXONE_QUEUE_LEN];
			memcpy(slot->data, rec, RUXONE_EVENT_LEN);
			if (body_len)
				memcpy(slot->data + RUXONE_EVENT_LEN, body,
				       body_len);
			slot->len = RUXONE_EVENT_LEN + body_len;
			shim->count++;
			queued = true;
		} else if (!data || body_len) {
			shim->dropped++;
		}
		if (shim->events_on)
			mod_delayed_work(system_long_wq, &shim->event_work, 0);
	}
	spin_unlock_irqrestore(&shim->lock, flags);
	return queued;
}

/*
 * Take the oldest queued event into @out (RUXONE_RECORD_MAX bytes); returns
 * its length (record and body), 0 if the queue is empty.
 */
u32 ruxone_shim_pop(struct ruxone_shim *shim, u8 *out)
{
	struct ruxone_record *slot;
	unsigned long flags;
	u32 len = 0;

	spin_lock_irqsave(&shim->lock, flags);
	if (shim->count) {
		slot = &shim->queue[shim->head];
		len = slot->len;
		memcpy(out, slot->data, len);
		shim->head = (shim->head + 1) % RUXONE_QUEUE_LEN;
		shim->count--;
	}
	spin_unlock_irqrestore(&shim->lock, flags);
	return len;
}

/* Where the sound of client @client is kept, NULL for no such slot. */
struct ruxone_sound __rcu **ruxone_shim_sound(struct ruxone_shim *shim,
					      u8 client)
{
	if (client < 1 || client > RUXONE_CLIENTS)
		return NULL;
	return &shim->sound[client - 1];
}

/* Events lost because the queue was full. */
u32 ruxone_shim_dropped(struct ruxone_shim *shim)
{
	unsigned long flags;
	u32 n;

	spin_lock_irqsave(&shim->lock, flags);
	n = shim->dropped;
	spin_unlock_irqrestore(&shim->lock, flags);
	return n;
}

static void ruxone_shim_event_work(struct work_struct *work)
{
	struct ruxone_shim *shim = container_of(to_delayed_work(work),
						struct ruxone_shim, event_work);
	u32 next_ms = shim->work(shim->ctx, shim);

	/* Self-requeue only; cancel_delayed_work_sync() handles it. */
	if (next_ms && !READ_ONCE(shim->stopping))
		queue_delayed_work(system_long_wq, &shim->event_work,
				   msecs_to_jiffies(next_ms));
}

/* Have the event work switch the controllers off, and wait for that. */
static void ruxone_shim_switch_off(struct ruxone_shim *shim,
				   enum ruxone_going going)
{
	unsigned long flags;
	bool stopping;

	spin_lock_irqsave(&shim->lock, flags);
	stopping = shim->stopping;
	if (!stopping) {
		/* Before the event work can see where the system goes. */
		reinit_completion(&shim->controllers_off);
		WRITE_ONCE(shim->going, going);
	}
	spin_unlock_irqrestore(&shim->lock, flags);
	if (stopping)
		return;

	ruxone_shim_kick(shim);
	if (!wait_for_completion_timeout(&shim->controllers_off,
					 msecs_to_jiffies(RUXONE_POWER_OFF_MS)))
		dev_warn(&shim->intf->dev,
			 "controllers not off after %u ms, going on\n",
			 RUXONE_POWER_OFF_MS);
}

/*
 * The system is going down; the USB devices still work. Before a power-off
 * or halt have the event work switch the controllers off, and wait for it.
 * For a restart they stay on, as with xone, and find the receiver again.
 */
static int ruxone_shim_reboot(struct notifier_block *nb, unsigned long action,
			      void *cmd)
{
	struct ruxone_shim *shim = container_of(nb, struct ruxone_shim, reboot);

	if (action != SYS_POWER_OFF && action != SYS_HALT)
		return NOTIFY_DONE;

	ruxone_shim_switch_off(shim, RUXONE_GOING_OFF);
	return NOTIFY_DONE;
}

/*
 * The USB core has no suspend callbacks to call here (the Rust API offers
 * none), so it unbinds the driver when the devices suspend and probes it
 * again after the resume. This runs before, while user space and the USB
 * devices still work. A suspend that fails before the devices' turn leaves
 * the driver bound: then the receiver goes on, or starts over if it was
 * already told to wake the system.
 */
static int ruxone_shim_sleep(struct notifier_block *nb, unsigned long action,
			     void *unused)
{
	struct ruxone_shim *shim = container_of(nb, struct ruxone_shim, sleep);
	unsigned long flags;

	switch (action) {
	case PM_SUSPEND_PREPARE:
		ruxone_shim_switch_off(shim, RUXONE_GOING_TO_SLEEP);
		break;
	case PM_HIBERNATION_PREPARE:
		ruxone_shim_switch_off(shim, RUXONE_GOING_TO_HIBERNATE);
		break;
	case PM_POST_SUSPEND:
	case PM_POST_HIBERNATION:
		spin_lock_irqsave(&shim->lock, flags);
		if (shim->going != RUXONE_GOING_OFF)
			WRITE_ONCE(shim->going, RUXONE_GOING_ON);
		spin_unlock_irqrestore(&shim->lock, flags);
		ruxone_shim_kick(shim);
		break;
	}
	return NOTIFY_DONE;
}

/* An enum ruxone_going: unless "on", switch the controllers off. */
u32 ruxone_shim_going(struct ruxone_shim *shim)
{
	return READ_ONCE(shim->going);
}

/* No controller is left: let the shutdown or suspend go on. */
void ruxone_shim_controllers_off(struct ruxone_shim *shim)
{
	complete_all(&shim->controllers_off);
}

/* The receiver may wake the system from sleep (its power/wakeup file). */
bool ruxone_shim_may_wake(struct ruxone_shim *shim)
{
	return test_wake || device_may_wakeup(&shim->udev->dev);
}

/*
 * Reset the receiver. The USB core unbinds the driver for that and probes it
 * again, see ruxone_shim_pre_reset().
 */
void ruxone_shim_start_over(struct ruxone_shim *shim)
{
	usb_queue_reset_device(shim->intf);
}

/*
 * Whether the USB port @port may be reset now, and note that it is: a reset can
 * end in a new probe, and that must not lead to the next one. Under a lock.
 */
static bool ruxone_shim_first_reset(const char *port)
{
	static struct {
		char port[32];
		unsigned long at;
	} last[4];
	int i, slot = 0;

	for (i = 0; i < ARRAY_SIZE(last); i++) {
		if (last[i].port[0] && !strcmp(last[i].port, port) &&
		    time_before(jiffies, last[i].at + RESET_AGAIN))
			return false;
		/* A free entry first, then the oldest. */
		if (last[slot].port[0] &&
		    (!last[i].port[0] ||
		     time_before(last[i].at, last[slot].at)))
			slot = i;
	}
	strscpy(last[slot].port, port);
	last[slot].at = jiffies;
	return true;
}

/*
 * Reset the receiver's USB port, from the start work, and stay bound. Fails if
 * the receiver is being unbound meanwhile, and with -EALREADY if that port was
 * reset not long ago. No IN URB may be in flight.
 */
int ruxone_shim_reset_port(struct ruxone_shim *shim)
{
	static DEFINE_MUTEX(one);
	int err;

	guard(mutex)(&one);
	err = usb_lock_device_for_reset(shim->udev, shim->intf);
	if (err)
		return err;
	if (!ruxone_shim_first_reset(dev_name(&shim->udev->dev))) {
		usb_unlock_device(shim->udev);
		return -EALREADY;
	}
	WRITE_ONCE(ruxone_shim_resetter, current);
	err = usb_reset_device(shim->udev);
	WRITE_ONCE(ruxone_shim_resetter, NULL);
	usb_unlock_device(shim->udev);
	return err;
}

/*
 * Run the event work now, also while events do not start it yet: to bring
 * the receiver up, or to try that again at once. Does nothing once stopping.
 */
void ruxone_shim_start(struct ruxone_shim *shim)
{
	unsigned long flags;

	spin_lock_irqsave(&shim->lock, flags);
	if (!shim->stopping)
		mod_delayed_work(system_long_wq, &shim->event_work, 0);
	spin_unlock_irqrestore(&shim->lock, flags);
}

/* The receiver is being unbound: a start in progress should give up. */
bool ruxone_shim_stopping(struct ruxone_shim *shim)
{
	return READ_ONCE(shim->stopping);
}

/*
 * Run the event work now and whenever an event is queued. Called once, from
 * the event work itself when the receiver is up.
 */
void ruxone_shim_start_events(struct ruxone_shim *shim)
{
	unsigned long flags;

	spin_lock_irqsave(&shim->lock, flags);
	if (!shim->stopping) {
		shim->events_on = true;
		mod_delayed_work(system_long_wq, &shim->event_work, 0);
	}
	spin_unlock_irqrestore(&shim->lock, flags);

	if (!register_reboot_notifier(&shim->reboot))
		shim->reboot_on = true;
	else
		dev_warn(&shim->intf->dev,
			 "controllers will stay on at power-off\n");
	if (!register_pm_notifier(&shim->sleep))
		shim->sleep_on = true;
	else
		dev_warn(&shim->intf->dev,
			 "controllers will stay on at suspend\n");
}

/*
 * Run the event work soon, without an event (force feedback). May be called
 * in atomic context; does nothing before the events start or once stopping.
 */
void ruxone_shim_kick(struct ruxone_shim *shim)
{
	unsigned long flags;

	spin_lock_irqsave(&shim->lock, flags);
	if (shim->events_on && !shim->stopping)
		mod_delayed_work(system_long_wq, &shim->event_work, 0);
	spin_unlock_irqrestore(&shim->lock, flags);
}

struct usb_interface *ruxone_shim_interface(struct ruxone_shim *shim)
{
	return shim->intf;
}

/* The receiver's number: the lowest one free when it was bound. */
int ruxone_shim_index(struct ruxone_shim *shim)
{
	return shim->index;
}

/* An attempt to start the receiver begins. Event work only. */
void ruxone_shim_begin_start(struct ruxone_shim *shim)
{
	ruxone_receiver_begin(shim->receiver);
}

/* Publish the receiver's status. Event work only. */
void ruxone_shim_set_status(struct ruxone_shim *shim,
			    const struct ruxone_receiver_status *status)
{
	ruxone_receiver_update(shim->receiver, status);
}

/* A controller found the receiver. Event work only. */
void ruxone_shim_heard(struct ruxone_shim *shim)
{
	ruxone_receiver_heard(shim->receiver);
}

/* Publish the receiver's channel. Event work only. */
void ruxone_shim_set_channel(struct ruxone_shim *shim, u8 channel)
{
	ruxone_receiver_set_channel(shim->receiver, channel);
}

/* Publish the end of the pairing window, 0 if closed. Event work only. */
void ruxone_shim_set_pairing(struct ruxone_shim *shim, u64 until)
{
	ruxone_receiver_set_pairing(shim->receiver, until);
}

/* See ruxone_receiver_take_pairing(). Event work only. */
int ruxone_shim_take_pairing(struct ruxone_shim *shim)
{
	return ruxone_receiver_take_pairing(shim->receiver);
}

/* The receiver's device in /sys/class/ruxone, while it is bound. */
struct device *ruxone_shim_receiver_device(struct ruxone_shim *shim)
{
	return ruxone_receiver_device(shim->receiver);
}

/*
 * Remove the receiver's status files and give its number back, once nothing
 * else is named after it and the shim is stopped.
 * Disconnect calls this itself: on 7.2 the USB core clears the interface's
 * driver data before the Rust driver core would drop it, so
 * ruxone_shim_free() does not run after an unbind there. That is why the event
 * queue, by far the largest part, is freed here too: a stopped shim takes no
 * event any more.
 */
void ruxone_shim_retire(struct ruxone_shim *shim)
{
	if (shim->index < 0)
		return;

	scoped_guard(mutex, &ruxone_bound_lock) {
		list_del(&shim->bound);
		if (shim->channels)
			ruxone_shim_tell_others(shim);
	}

	ruxone_receiver_free(shim->receiver);
	shim->receiver = NULL;

	ida_free(&ruxone_receivers, shim->index);
	shim->index = -1;

	kvfree(shim->queue);
	shim->queue = NULL;
	shim->count = 0;
}

/*
 * Final stop. Idempotent; afterwards no completion, recovery or event work
 * runs or is queued, and every IN URB is freed.
 */
void ruxone_shim_stop(struct ruxone_shim *shim)
{
	unsigned long flags;
	unsigned int i;

	spin_lock_irqsave(&shim->lock, flags);
	WRITE_ONCE(shim->stopping, true);
	shim->events_on = false;
	spin_unlock_irqrestore(&shim->lock, flags);

	/* Ends a wait in a notifier. */
	complete_all(&shim->controllers_off);

	for (i = 0; i < RUXONE_IN_EPS; i++)
		usb_poison_anchored_urbs(&shim->in[i].active);
	/*
	 * No completion runs now, and an URB that a start in progress still
	 * submits is refused. Once the event work has ended, nothing queues
	 * the recovery again.
	 */
	cancel_delayed_work_sync(&shim->event_work);
	for (i = 0; i < RUXONE_IN_EPS; i++)
		cancel_delayed_work_sync(&shim->in[i].recover);
	for (i = 0; i < RUXONE_IN_EPS; i++)
		ruxone_shim_free_parked(&shim->in[i]);

	/*
	 * Only now: the event work registers the notifiers at the end of a
	 * start. Unregistering waits for a running notifier to return.
	 */
	if (shim->reboot_on) {
		unregister_reboot_notifier(&shim->reboot);
		shim->reboot_on = false;
	}
	if (shim->sleep_on) {
		unregister_pm_notifier(&shim->sleep);
		shim->sleep_on = false;
	}
}

void ruxone_shim_free(struct ruxone_shim *shim)
{
	if (!shim)
		return;

	ruxone_shim_stop(shim);
	ruxone_shim_retire(shim);
	kfree(shim);
}

u64 ruxone_shim_now_ms(void)
{
	return ktime_to_ms(ktime_get());
}

u32 ruxone_shim_param_channel(void)
{
	return channel;
}

u32 ruxone_shim_param_idle_timeout(void)
{
	return READ_ONCE(idle_timeout);
}

/* The parameter's text, "" if not given. It never changes. */
const char *ruxone_shim_param_radio_address(void)
{
	return radio_address ?: "";
}

bool ruxone_shim_param_test_events(void)
{
	return test_events;
}

u32 ruxone_shim_param_test_gip(void)
{
	return test_gip;
}

/* The parameter's text, "" if not given. It never changes. */
const char *ruxone_shim_param_test_pads(void)
{
	return test_pads ?: "";
}

u32 ruxone_shim_param_test_busy(void)
{
	return min(test_busy, 100u);
}

u32 ruxone_shim_param_test_start_errors(void)
{
	return test_start_errors;
}

bool ruxone_shim_param_test_auth_fail(void)
{
	return test_auth_fail;
}

int ruxone_shim_param_test_in_error(void)
{
	/* An errno that means "gone" would end the reading for good. */
	if (test_in_error > 0 &&
	    ruxone_shim_classify(-test_in_error) == RUXONE_RX_GONE) {
		pr_warn("ruxone: test_in_error=%d ignored: not a transfer error\n",
			test_in_error);
		return 0;
	}
	return test_in_error;
}
