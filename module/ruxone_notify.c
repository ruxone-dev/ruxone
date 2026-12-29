// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone "change" uevents of the devices in /sys/class/ruxone. A burst of
 * changes becomes one event that names each changed attribute once.
 */
#include <linux/device.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/workqueue.h>

#include "ruxone_sysfs.h"

#define RUXONE_NOTIFY_MS 100

static void ruxone_notify_work(struct work_struct *work)
{
	struct ruxone_notify *notify = container_of(to_delayed_work(work),
						    struct ruxone_notify, work);
	char changed[128];
	char *envp[2] = { changed };
	const char *sep = "";
	unsigned int what;
	unsigned int i;
	int len;

	spin_lock(&notify->lock);
	what = notify->changed;
	notify->changed = 0;
	notify->next = jiffies + msecs_to_jiffies(RUXONE_NOTIFY_MS);
	spin_unlock(&notify->lock);
	if (!what)
		return;

	len = scnprintf(changed, sizeof(changed), "RUXONE_CHANGED=");
	for (i = 0; i < notify->count; i++) {
		if (!(what & BIT(i)))
			continue;
		len += scnprintf(changed + len, sizeof(changed) - len, "%s%s",
				 sep, notify->names[i]);
		sep = " ";
	}
	kobject_uevent_env(&notify->dev->kobj, KOBJ_CHANGE, envp);
}

void ruxone_notify_init(struct ruxone_notify *notify, struct device *dev,
			const char * const *names, unsigned int count)
{
	notify->dev = dev;
	notify->names = names;
	notify->count = count;
	spin_lock_init(&notify->lock);
	notify->next = jiffies;
	INIT_DELAYED_WORK(&notify->work, ruxone_notify_work);
}

/* Announce @what (one bit per name) soon. Process context. */
void ruxone_notify_changed(struct ruxone_notify *notify, unsigned int what)
{
	unsigned long now = jiffies;
	unsigned long delay = 0;

	if (!what)
		return;

	spin_lock(&notify->lock);
	if (!notify->stopped) {
		notify->changed |= what;
		/* Bounded: after a long quiet time jiffies may have wrapped. */
		if (time_before(now, notify->next))
			delay = min(notify->next - now,
				    msecs_to_jiffies(RUXONE_NOTIFY_MS));
		/* Does nothing if one is already on its way. */
		queue_delayed_work(system_percpu_wq, &notify->work, delay);
	}
	spin_unlock(&notify->lock);
}

/* Announce nothing any more; waits for an event being sent. */
void ruxone_notify_stop(struct ruxone_notify *notify)
{
	spin_lock(&notify->lock);
	notify->stopped = true;
	spin_unlock(&notify->lock);
	cancel_delayed_work_sync(&notify->work);
}
