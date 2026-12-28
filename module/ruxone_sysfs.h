/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * What the files behind /sys/class/ruxone share (ruxone_receiver.c,
 * ruxone_controller.c): the class and the "change" uevents.
 */
#ifndef RUXONE_SYSFS_H
#define RUXONE_SYSFS_H

#include <linux/device/class.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>

struct device;

extern const struct class ruxone_class;

/*
 * Announces changes of a device's attributes with "change" uevents that name
 * them in RUXONE_CHANGED, at most one per 100 ms (ruxone_notify.c).
 */
struct ruxone_notify {
	struct device *dev;
	/* What bit N of a change is called. */
	const char * const *names;
	unsigned int count;
	/* Protects the fields below. */
	spinlock_t lock;
	/* Not announced yet. */
	unsigned int changed;
	/* Earliest time of the next announcement (jiffies). */
	unsigned long next;
	bool stopped;
	struct delayed_work work;
};

void ruxone_notify_init(struct ruxone_notify *notify, struct device *dev,
			const char * const *names, unsigned int count);
void ruxone_notify_changed(struct ruxone_notify *notify, unsigned int what);
void ruxone_notify_stop(struct ruxone_notify *notify);

#endif /* RUXONE_SYSFS_H */
