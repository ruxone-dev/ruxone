// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Headset sound for the Rust part: an ALSA card per running headset, as
 * xone's driver/headset.c, with one playback and one capture stream in the
 * headset's own formats and its volume as mixer controls. One whose link is not
 * protected has no capture stream: anybody nearby could listen to it.
 *
 * A timer sends one packet of samples every 8 ms while a program plays and for
 * a second after it stopped, then leaves the radio alone. The packets have
 * their own URBs, so sound waits for nobody and nobody for sound; a packet
 * without a free URB is dropped. Microphone samples come straight from the
 * receive completion; a program that records gets silence while the headset
 * sends none, or it would see an error.
 *
 * The message around the samples is made in Rust (headset.rs, client.rs); only
 * its sequence number and the samples are filled in here.
 *
 * The card is added and removed by the event work (or after
 * ruxone_shim_stop()). Programs may keep its files open longer: from then on
 * nothing here touches the receiver, and the last close frees the rest.
 */
#include <linux/hrtimer.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/usb.h>
#include <sound/control.h>
#include <sound/core.h>
#include <sound/initval.h>
#include <sound/pcm.h>

#include "ruxone_shim.h"

#define SOUND_URBS	8		/* 64 ms */
#define SOUND_TAIL	125		/* packets of silence after a stop */
#define SOUND_CATCH_UP	2		/* packets sent at once after a delay */
#define SOUND_QUIET	12		/* intervals until silence is recorded */
#define SOUND_INTERVAL	ms_to_ktime(RUXONE_SOUND_INTERVAL_MS)

struct ruxone_sound_stream {
	struct snd_pcm_substream *sub;	/* while it runs */
	unsigned int pos, period;	/* bytes: in the buffer, in the period */
};

struct ruxone_sound {
	struct snd_card *card;
	struct usb_interface *intf;	/* only while shim is set */
	const void *ctx;
	struct ruxone_sound_setup setup;	/* without its message */
	struct hrtimer timer;
	struct usb_anchor anchor;	/* in flight */
	/* Template of every packet; the timer's own. */
	u8 *message;

	spinlock_t lock;		/* everything below */
	struct ruxone_shim *shim;	/* NULL once it is removed */
	struct ruxone_sound_stream play, record;
	bool timer_on;
	unsigned int tail;		/* packets of silence still to send */
	unsigned int quiet;		/* intervals since the last recorded */
	u8 seq;
	struct urb *urbs[SOUND_URBS];
	unsigned long urbs_free;	/* BIT(index) */
	unsigned int sent, dropped, failed, recorded;
	struct ruxone_sound_levels levels;	/* as the programs see them */
	u8 wanted;			/* BIT(control): not yet passed on */
	bool used;			/* a stream ran since it was asked */

	struct snd_kcontrol *controls[RUXONE_SOUND_CONTROLS];
};

/* ---- samples ---- */

/* Advance a stream by @len bytes; true if a period is over. */
static bool ruxone_sound_advance(struct ruxone_sound_stream *st, size_t len)
{
	struct snd_pcm_runtime *rt = st->sub->runtime;
	size_t period = frames_to_bytes(rt, rt->period_size);

	st->pos = (st->pos + len) % frames_to_bytes(rt, rt->buffer_size);
	st->period += len;
	if (st->period < period)
		return false;
	st->period %= period;
	return true;
}

/*
 * Frames that the program wrote and that are not played yet. ALSA's own count
 * (hw_ptr) stands still within a period, st->pos does not.
 */
static snd_pcm_sframes_t
ruxone_sound_ready(const struct ruxone_sound_stream *st)
{
	struct snd_pcm_runtime *rt = st->sub->runtime;
	snd_pcm_uframes_t hw = READ_ONCE(rt->status->hw_ptr);
	snd_pcm_sframes_t half = rt->boundary / 2;
	snd_pcm_sframes_t ready = READ_ONCE(rt->control->appl_ptr) - hw;
	snd_pcm_uframes_t ahead = bytes_to_frames(rt, st->pos) +
				  rt->buffer_size - hw % rt->buffer_size;

	/* One of the two wrapped. */
	if (ready < -half)
		ready += rt->boundary;
	else if (ready > half)
		ready -= rt->boundary;
	return ready - (snd_pcm_sframes_t)(ahead % rt->buffer_size);
}

/*
 * The mixer says that the speakers are off. A headset on the jack may report
 * itself muted and go on playing what it is sent, so it is sent silence. Not if
 * the switch is read-only: nobody could turn the sound on again.
 */
static bool ruxone_sound_muted(const struct ruxone_sound *s)
{
	lockdep_assert_held(&s->lock);
	return s->levels.writable[1] && !s->levels.value[1];
}

/*
 * The next interval for the speakers: what the program wrote, the rest
 * silence; only silence while muted, but the stream goes on. Returns the stream
 * if a period of it is over.
 */
static struct snd_pcm_substream *ruxone_sound_next(struct ruxone_sound *s)
{
	struct ruxone_sound_stream *st = &s->play;
	u8 *samples = s->message + s->setup.samples_at;
	size_t len = s->setup.play.interval;
	struct snd_pcm_runtime *rt;
	snd_pcm_sframes_t ready;
	size_t n, first;

	lockdep_assert_held(&s->lock);
	memset(samples, 0, len);
	if (!st->sub)
		return NULL;
	rt = st->sub->runtime;
	ready = ruxone_sound_ready(st);
	n = ready > 0 && !ruxone_sound_muted(s) ?
	    min_t(size_t, len, frames_to_bytes(rt, ready)) : 0;
	first = min_t(size_t, n,
		      frames_to_bytes(rt, rt->buffer_size) - st->pos);
	memcpy(samples, rt->dma_area + st->pos, first);
	memcpy(samples + first, rt->dma_area, n - first);
	return ruxone_sound_advance(st, len) ? st->sub : NULL;
}

/*
 * Put @len bytes into the buffer of the program that records, silence if
 * @data is NULL. Returns the stream if a period of it is over.
 */
static struct snd_pcm_substream *ruxone_sound_record(struct ruxone_sound *s,
						     const u8 *data, size_t len)
{
	struct ruxone_sound_stream *st = &s->record;
	struct snd_pcm_runtime *rt;
	size_t size, first;

	lockdep_assert_held(&s->lock);
	if (!st->sub || !len)
		return NULL;
	rt = st->sub->runtime;
	size = frames_to_bytes(rt, rt->buffer_size);
	/* More than any headset sends at once. */
	if (len > size)
		return NULL;
	first = min_t(size_t, len, size - st->pos);
	if (data) {
		memcpy(rt->dma_area + st->pos, data, first);
		memcpy(rt->dma_area, data + first, len - first);
	} else {
		memset(rt->dma_area + st->pos, 0, first);
		memset(rt->dma_area, 0, len - first);
	}
	return ruxone_sound_advance(st, len) ? st->sub : NULL;
}

static void ruxone_sound_sent(struct urb *urb)
{
	struct ruxone_sound *s = urb->context;
	unsigned long flags;
	int i;

	spin_lock_irqsave(&s->lock, flags);
	if (urb->status)
		s->failed++;
	for (i = 0; i < SOUND_URBS; i++)
		if (s->urbs[i] == urb)
			s->urbs_free |= BIT(i);
	spin_unlock_irqrestore(&s->lock, flags);
}

/* Send the message to the headset. */
static void ruxone_sound_send(struct ruxone_sound *s)
{
	struct urb *urb;
	int i;

	lockdep_assert_held(&s->lock);
	/* The samples have a sequence of their own, never 0. */
	s->seq = s->seq == 0xff ? 1 : s->seq + 1;
	s->message[s->setup.sequence_at] = s->seq;
	if (s->setup.off_air)
		return;
	if (!s->urbs_free) {
		s->dropped++;
		return;
	}
	i = __ffs(s->urbs_free);
	urb = s->urbs[i];
	memcpy(urb->transfer_buffer, s->message, s->setup.message_len);
	s->urbs_free &= ~BIT(i);
	usb_anchor_urb(urb, &s->anchor);
	if (usb_submit_urb(urb, GFP_ATOMIC)) {
		usb_unanchor_urb(urb);
		s->urbs_free |= BIT(i);
		s->failed++;
	} else {
		s->sent++;
	}
}

/* One interval, both ways. False if there is nothing to do. */
static bool ruxone_sound_interval(struct ruxone_sound *s)
{
	struct snd_pcm_substream *over = NULL, *silent = NULL;
	struct ruxone_shim *shim;
	bool sent = false;

	scoped_guard(spinlock_irqsave, &s->lock) {
		shim = s->shim;
		if (!shim || (!s->play.sub && !s->tail && !s->record.sub)) {
			s->timer_on = false;
			return false;
		}
		if (s->record.sub && ++s->quiet > SOUND_QUIET)
			silent = ruxone_sound_record(s, NULL,
						     s->setup.record.interval);
		if (s->play.sub)
			s->tail = SOUND_TAIL;
		else if (s->tail)
			s->tail--;
		else
			break;
		over = ruxone_sound_next(s);
		ruxone_sound_send(s);
		sent = true;
	}
	/* These take other locks. */
	if (silent)
		snd_pcm_period_elapsed(silent);
	if (over)
		snd_pcm_period_elapsed(over);
	/* test_gip: its microphone hears that. */
	if (sent && s->setup.test)
		s->setup.test(s->ctx, shim, s->setup.client,
			      s->message + s->setup.packet_at,
			      s->setup.samples_at + s->setup.play.interval -
			      s->setup.packet_at);
	return true;
}

/*
 * The streams and the receiver stay as long as this runs: whoever takes them
 * away waits for it.
 */
static enum hrtimer_restart ruxone_sound_tick(struct hrtimer *timer)
{
	struct ruxone_sound *s = container_of(timer, struct ruxone_sound, timer);
	u64 n = hrtimer_forward_now(timer, SOUND_INTERVAL);

	guard(rcu)();
	for (n = min(n, SOUND_CATCH_UP); n; n--)
		if (!ruxone_sound_interval(s))
			return HRTIMER_NORESTART;
	return HRTIMER_RESTART;
}

static bool ruxone_sound_records(const struct ruxone_sound *s)
{
	return s->setup.record.channels;
}

/*
 * GIP client id of the headset that runs behind client @client, or -1; also -1
 * if its frames are protected and @protected is false, or the other way round.
 * In any context.
 */
int ruxone_sound_running(struct ruxone_shim *shim, u8 client, bool protected)
{
	struct ruxone_sound __rcu **slot = ruxone_shim_sound(shim, client);
	struct ruxone_sound *s;

	guard(rcu)();
	s = slot ? rcu_dereference(*slot) : NULL;
	if (!s || protected != ruxone_sound_records(s))
		return -1;
	return s->setup.headset;
}

/*
 * @len bytes of samples from the microphone of that headset; a part of a
 * frame at the end is dropped, and so is all of a microphone that is to stay
 * off. In any context, so that sound neither waits
 * for the event work nor fills its queue.
 */
void ruxone_sound_samples(struct ruxone_shim *shim, u8 client, const u8 *data,
			  u32 len)
{
	struct ruxone_sound __rcu **slot = ruxone_shim_sound(shim, client);
	struct snd_pcm_substream *over;
	struct ruxone_sound *s;

	guard(rcu)();
	s = slot ? rcu_dereference(*slot) : NULL;
	if (!s || !ruxone_sound_records(s))
		return;
	len -= len % (2 * s->setup.record.channels);
	scoped_guard(spinlock_irqsave, &s->lock) {
		s->recorded++;
		s->quiet = 0;
		over = ruxone_sound_record(s, data, len);
	}
	if (over)
		snd_pcm_period_elapsed(over);
}

/* ---- PCM ---- */

static struct ruxone_sound_stream *
ruxone_sound_stream(struct ruxone_sound *s, const struct snd_pcm_substream *sub)
{
	return sub->stream == SNDRV_PCM_STREAM_PLAYBACK ? &s->play : &s->record;
}

static int ruxone_sound_open(struct snd_pcm_substream *sub)
{
	struct ruxone_sound *s = snd_pcm_substream_chip(sub);
	const struct ruxone_sound_format *f =
		sub->stream == SNDRV_PCM_STREAM_PLAYBACK ? &s->setup.play :
							   &s->setup.record;
	struct snd_pcm_hardware *hw = &sub->runtime->hw;

	hw->info = SNDRV_PCM_INFO_MMAP | SNDRV_PCM_INFO_MMAP_VALID |
		   SNDRV_PCM_INFO_INTERLEAVED | SNDRV_PCM_INFO_BLOCK_TRANSFER |
		   SNDRV_PCM_INFO_BATCH;
	hw->formats = SNDRV_PCM_FMTBIT_S16_LE;
	hw->rates = SNDRV_PCM_RATE_KNOT;
	hw->rate_min = f->rate;
	hw->rate_max = hw->rate_min;
	hw->channels_min = f->channels;
	hw->channels_max = hw->channels_min;
	hw->period_bytes_min = f->interval;
	hw->period_bytes_max = 32 * f->interval;
	hw->periods_min = 2;
	hw->periods_max = 64;
	hw->buffer_bytes_max = 64 * f->interval;
	return 0;
}

static int ruxone_sound_close(struct snd_pcm_substream *sub)
{
	return 0;
}

static int ruxone_sound_prepare(struct snd_pcm_substream *sub)
{
	struct ruxone_sound *s = snd_pcm_substream_chip(sub);
	struct ruxone_sound_stream *st = ruxone_sound_stream(s, sub);

	guard(spinlock_irqsave)(&s->lock);
	st->pos = 0;
	st->period = 0;
	return 0;
}

static int ruxone_sound_trigger(struct snd_pcm_substream *sub, int cmd)
{
	struct ruxone_sound *s = snd_pcm_substream_chip(sub);
	struct ruxone_sound_stream *st = ruxone_sound_stream(s, sub);

	guard(spinlock_irqsave)(&s->lock);
	switch (cmd) {
	case SNDRV_PCM_TRIGGER_START:
		if (!s->shim)
			return -ENODEV;
		st->sub = sub;
		s->used = true;
		if (!s->timer_on) {
			s->timer_on = true;
			hrtimer_start(&s->timer, 0, HRTIMER_MODE_REL_SOFT);
		}
		return 0;
	case SNDRV_PCM_TRIGGER_STOP:
	case SNDRV_PCM_TRIGGER_SUSPEND:
		/* It ran until now. */
		if (st->sub)
			s->used = true;
		st->sub = NULL;
		return 0;
	default:
		return -EINVAL;
	}
}

/* After a stop: wait for a timer or a completion that still reports periods. */
static int ruxone_sound_sync_stop(struct snd_pcm_substream *sub)
{
	synchronize_rcu();
	return 0;
}

static snd_pcm_uframes_t ruxone_sound_pointer(struct snd_pcm_substream *sub)
{
	struct ruxone_sound *s = snd_pcm_substream_chip(sub);

	guard(spinlock_irqsave)(&s->lock);
	return bytes_to_frames(sub->runtime, ruxone_sound_stream(s, sub)->pos);
}

static const struct snd_pcm_ops ruxone_sound_ops = {
	.open = ruxone_sound_open,
	.close = ruxone_sound_close,
	.prepare = ruxone_sound_prepare,
	.trigger = ruxone_sound_trigger,
	.sync_stop = ruxone_sound_sync_stop,
	.pointer = ruxone_sound_pointer,
};

/* ---- mixer ---- */

/* Names that sound servers know from USB headsets; private_value: the index. */
static const char * const ruxone_sound_mixer[RUXONE_SOUND_CONTROLS] = {
	"PCM Playback Volume",
	"PCM Playback Switch",
	"Mic Capture Volume",
	"Mic Capture Switch",
};

static unsigned int ruxone_sound_max(unsigned long control)
{
	return control % 2 ? 1 : 100;
}

static int ruxone_sound_info(struct snd_kcontrol *k,
			     struct snd_ctl_elem_info *info)
{
	unsigned int max = ruxone_sound_max(k->private_value);

	info->type = max == 1 ? SNDRV_CTL_ELEM_TYPE_BOOLEAN :
				SNDRV_CTL_ELEM_TYPE_INTEGER;
	info->count = 1;
	info->value.integer.min = 0;
	info->value.integer.max = max;
	return 0;
}

static int ruxone_sound_get(struct snd_kcontrol *k,
			    struct snd_ctl_elem_value *value)
{
	struct ruxone_sound *s = snd_kcontrol_chip(k);

	guard(spinlock_irqsave)(&s->lock);
	value->value.integer.value[0] = s->levels.value[k->private_value];
	return 0;
}

/* The event work passes it on; the headset's answer may correct it. */
static int ruxone_sound_put(struct snd_kcontrol *k,
			    struct snd_ctl_elem_value *value)
{
	struct ruxone_sound *s = snd_kcontrol_chip(k);
	long v = value->value.integer.value[0];
	unsigned long i = k->private_value;

	if (v < 0 || v > ruxone_sound_max(i))
		return -EINVAL;

	guard(spinlock_irqsave)(&s->lock);
	if (!s->shim)
		return -ENODEV;
	if (!s->levels.writable[i])
		return -EPERM;
	if (s->levels.value[i] == v)
		return 0;
	s->levels.value[i] = v;
	s->wanted |= BIT(i);
	ruxone_shim_kick(s->shim);
	return 1;
}

/*
 * A headset that never reports its volume gets none of them, and one whose
 * microphone stays off only those of the speakers.
 */
static void ruxone_sound_add_controls(struct ruxone_sound *s)
{
	struct snd_kcontrol *k;
	int count = ruxone_sound_records(s) ? RUXONE_SOUND_CONTROLS : 2;
	int i;

	for (i = 0; i < count; i++) {
		struct snd_kcontrol_new new = {
			.iface = SNDRV_CTL_ELEM_IFACE_MIXER,
			.name = ruxone_sound_mixer[i],
			.access = SNDRV_CTL_ELEM_ACCESS_READ,
			.info = ruxone_sound_info,
			.get = ruxone_sound_get,
			.private_value = i,
		};

		if (s->levels.writable[i]) {
			new.access = SNDRV_CTL_ELEM_ACCESS_READWRITE;
			new.put = ruxone_sound_put;
		}
		k = snd_ctl_new1(&new, s);
		if (k && !snd_ctl_add(s->card, k))
			s->controls[i] = k;
	}
}

/* The headset reported its volume. Process context. */
void ruxone_sound_volume(struct ruxone_sound *s,
			 const struct ruxone_sound_levels *levels)
{
	struct ruxone_sound_levels old;
	u8 changed = 0;
	int i;

	scoped_guard(spinlock_irqsave, &s->lock) {
		old = s->levels;
		s->levels = *levels;
		for (i = 0; i < RUXONE_SOUND_CONTROLS; i++) {
			/* Not yet passed on: still what the programs see. */
			if (s->wanted & BIT(i) && levels->writable[i])
				s->levels.value[i] = old.value[i];
			if (s->levels.value[i] != old.value[i])
				changed |= BIT(i);
		}
	}
	if (!s->controls[0]) {
		ruxone_sound_add_controls(s);
		return;
	}
	for (i = 0; i < RUXONE_SOUND_CONTROLS; i++)
		if (s->controls[i] && changed & BIT(i))
			snd_ctl_notify(s->card, SNDRV_CTL_EVENT_MASK_VALUE,
				       &s->controls[i]->id);
}

/*
 * What programs want changed since the last time: the controls (BIT(index)),
 * and their values in @value (RUXONE_SOUND_CONTROLS).
 */
u32 ruxone_sound_take(struct ruxone_sound *s, u8 *value)
{
	u32 wanted;

	guard(spinlock_irqsave)(&s->lock);
	wanted = s->wanted;
	s->wanted = 0;
	memcpy(value, s->levels.value, RUXONE_SOUND_CONTROLS);
	return wanted;
}

/* Whether a stream runs, or did since the last call. */
bool ruxone_sound_used(struct ruxone_sound *s)
{
	bool used;

	guard(spinlock_irqsave)(&s->lock);
	used = s->used || s->play.sub || s->record.sub;
	s->used = false;
	return used;
}

/* ---- the card ---- */

static void ruxone_sound_release(struct snd_card *card)
{
	struct ruxone_sound *s = card->private_data;
	int i;

	for (i = 0; i < SOUND_URBS; i++)
		usb_free_urb(s->urbs[i]);	/* with its buffer */
	kfree(s->message);
	kfree(s);
}

/* From now on nothing here touches the receiver. */
static void ruxone_sound_halt(struct ruxone_sound *s)
{
	scoped_guard(spinlock_irqsave, &s->lock)
		s->shim = NULL;
	/* No timer starts any more, and none submits. */
	hrtimer_cancel(&s->timer);
	synchronize_rcu();
	usb_kill_anchored_urbs(&s->anchor);
}

static int ruxone_sound_new_urbs(struct ruxone_sound *s)
{
	struct usb_device *udev = interface_to_usbdev(s->intf);
	struct urb *urb;
	u8 *buf;
	int i;

	for (i = 0; i < SOUND_URBS; i++) {
		urb = usb_alloc_urb(0, GFP_KERNEL);
		if (!urb)
			return -ENOMEM;
		s->urbs[i] = urb;
		buf = kmalloc(s->setup.message_len, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;
		usb_fill_bulk_urb(urb, udev,
				  usb_sndbulkpipe(udev, s->setup.ep), buf,
				  s->setup.message_len, ruxone_sound_sent, s);
		urb->transfer_flags |= URB_FREE_BUFFER;
		s->urbs_free |= BIT(i);
	}
	return 0;
}

static int ruxone_sound_new_pcm(struct ruxone_sound *s)
{
	bool records = ruxone_sound_records(s);
	struct snd_pcm *pcm;
	int err;

	err = snd_pcm_new(s->card, "Xbox Headset", 0, 1, records, &pcm);
	if (err)
		return err;
	pcm->private_data = s;
	strscpy(pcm->name, "Xbox Headset", sizeof(pcm->name));
	snd_pcm_set_ops(pcm, SNDRV_PCM_STREAM_PLAYBACK, &ruxone_sound_ops);
	if (records)
		snd_pcm_set_ops(pcm, SNDRV_PCM_STREAM_CAPTURE,
				&ruxone_sound_ops);
	return snd_pcm_set_managed_buffer_all(pcm, SNDRV_DMA_TYPE_VMALLOC, NULL,
					      0, 0);
}

/*
 * Register the sound card of the headset that runs behind client
 * @setup->client; @levels is its volume or NULL. Everything is copied. At most
 * one per client, and @shim stays until ruxone_sound_free(). Process context.
 */
int ruxone_sound_new(struct ruxone_shim *shim, const void *ctx,
		     struct ruxone_controller *controller,
		     const struct ruxone_sound_setup *setup,
		     const struct ruxone_sound_levels *levels,
		     struct ruxone_sound **out)
{
	struct ruxone_sound __rcu **slot;
	struct ruxone_sound *s;
	struct snd_card *card;
	char path[40] = "";
	int err;

	if (!shim || !controller || !setup || !setup->message || !out ||
	    setup->sequence_at >= setup->message_len ||
	    setup->packet_at >= setup->samples_at ||
	    setup->samples_at > setup->message_len ||
	    setup->play.interval > setup->message_len - setup->samples_at ||
	    !setup->play.interval || !setup->play.channels ||
	    !setup->record.interval != !setup->record.channels)
		return -EINVAL;
	slot = ruxone_shim_sound(shim, setup->client);
	if (!slot)
		return -EINVAL;

	err = snd_card_new(ruxone_controller_device(controller), -1, "Headset",
			   THIS_MODULE, 0, &card);
	if (err)
		return err;
	s = kzalloc_obj(*s, GFP_KERNEL);
	if (!s) {
		err = -ENOMEM;
		goto err_card;
	}
	s->card = card;
	card->private_data = s;
	card->private_free = ruxone_sound_release;
	spin_lock_init(&s->lock);
	init_usb_anchor(&s->anchor);
	hrtimer_setup(&s->timer, ruxone_sound_tick, CLOCK_MONOTONIC,
		      HRTIMER_MODE_REL_SOFT);
	s->shim = shim;
	s->intf = ruxone_shim_interface(shim);
	s->ctx = ctx;
	s->setup = *setup;
	s->setup.message = NULL;
	s->message = kmemdup(setup->message, setup->message_len, GFP_KERNEL);
	if (!s->message) {
		err = -ENOMEM;
		goto err_card;
	}

	err = ruxone_sound_new_urbs(s);
	if (!err)
		err = ruxone_sound_new_pcm(s);
	if (err)
		goto err_card;
	usb_make_path(interface_to_usbdev(s->intf), path, sizeof(path));
	strscpy(card->driver, "ruxone", sizeof(card->driver));
	strscpy(card->shortname, "Xbox Headset", sizeof(card->shortname));
	snprintf(card->longname, sizeof(card->longname),
		 "Xbox Headset at %s, controller %u", path, setup->client);
	if (levels) {
		s->levels = *levels;
		ruxone_sound_add_controls(s);
	}
	err = snd_card_register(card);
	if (err) {
		/* A program may have found it already. */
		ruxone_sound_halt(s);
		goto err_card;
	}

	rcu_assign_pointer(*slot, s);
	*out = s;
	dev_info_ratelimited(&s->intf->dev, "client %d: headset sound on: card %d, plays %u Hz x%u, records %u Hz x%u\n",
			     setup->client, card->number, setup->play.rate,
			     setup->play.channels, setup->record.rate,
			     setup->record.channels);
	return 0;

err_card:
	snd_card_free(card);
	return err;
}

/*
 * Remove the sound card; programs that use it get errors from then on. The
 * caller must not use @s any more. Process context.
 */
void ruxone_sound_free(struct ruxone_sound *s)
{
	if (!s)
		return;
	rcu_assign_pointer(*ruxone_shim_sound(s->shim, s->setup.client), NULL);
	ruxone_sound_halt(s);
	dev_info_ratelimited(&s->intf->dev, "client %d: headset sound off (%u packets sent, %u dropped, %u failed, %u received)\n",
			     s->setup.client, s->sent, s->dropped, s->failed, s->recorded);
	snd_card_free_when_closed(s->card);
}
