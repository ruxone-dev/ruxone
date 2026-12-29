// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * ruxone batteries: one power supply device per gamepad, as xone registers
 * them (driver/common.c). The kernel's Rust API has no power supply
 * abstraction yet, so this lives in C; the values are decided in Rust
 * (battery.rs).
 *
 * Updates come from the event work only; the properties are read from any
 * process context, each on its own, so the fields need no lock.
 */
#include <linux/array_size.h>
#include <linux/build_bug.h>
#include <linux/err.h>
#include <linux/power_supply.h>
#include <linux/slab.h>
#include <linux/usb.h>

#include "ruxone_shim.h"

/* battery.rs uses these values. */
static_assert(POWER_SUPPLY_STATUS_UNKNOWN == 0);
static_assert(POWER_SUPPLY_STATUS_CHARGING == 1);
static_assert(POWER_SUPPLY_STATUS_DISCHARGING == 2);
static_assert(POWER_SUPPLY_STATUS_NOT_CHARGING == 3);
static_assert(POWER_SUPPLY_CAPACITY_LEVEL_UNKNOWN == 0);
static_assert(POWER_SUPPLY_CAPACITY_LEVEL_LOW == 2);
static_assert(POWER_SUPPLY_CAPACITY_LEVEL_NORMAL == 3);
static_assert(POWER_SUPPLY_CAPACITY_LEVEL_HIGH == 4);
static_assert(POWER_SUPPLY_CAPACITY_LEVEL_FULL == 5);

struct ruxone_battery {
	struct power_supply *psy;
	struct power_supply_desc desc;
	const char *model;
	struct ruxone_battery_state state;
	char name[32];
};

static const enum power_supply_property ruxone_battery_props[] = {
	POWER_SUPPLY_PROP_STATUS,
	POWER_SUPPLY_PROP_HEALTH,
	POWER_SUPPLY_PROP_PRESENT,
	POWER_SUPPLY_PROP_CAPACITY_LEVEL,
	POWER_SUPPLY_PROP_SCOPE,
	POWER_SUPPLY_PROP_MODEL_NAME,
};

static int ruxone_battery_health(u8 health)
{
	switch (health) {
	case RUXONE_BATTERY_GOOD:
		return POWER_SUPPLY_HEALTH_GOOD;
	case RUXONE_BATTERY_FAILURE:
		return POWER_SUPPLY_HEALTH_UNSPEC_FAILURE;
	default:
		return POWER_SUPPLY_HEALTH_UNKNOWN;
	}
}

static int ruxone_battery_get(struct power_supply *psy,
			      enum power_supply_property prop,
			      union power_supply_propval *val)
{
	struct ruxone_battery *battery = power_supply_get_drvdata(psy);

	switch (prop) {
	case POWER_SUPPLY_PROP_STATUS:
		val->intval = READ_ONCE(battery->state.status);
		return 0;
	case POWER_SUPPLY_PROP_HEALTH:
		val->intval =
			ruxone_battery_health(READ_ONCE(battery->state.health));
		return 0;
	case POWER_SUPPLY_PROP_PRESENT:
		val->intval = READ_ONCE(battery->state.present);
		return 0;
	case POWER_SUPPLY_PROP_CAPACITY_LEVEL:
		val->intval = READ_ONCE(battery->state.level);
		return 0;
	case POWER_SUPPLY_PROP_SCOPE:
		val->intval = POWER_SUPPLY_SCOPE_DEVICE;
		return 0;
	case POWER_SUPPLY_PROP_MODEL_NAME:
		val->strval = battery->model;
		return 0;
	default:
		return -EINVAL;
	}
}

/*
 * Register the battery of GIP client @client. @model must stay valid while
 * the device exists (a string constant).
 */
int ruxone_battery_new(struct ruxone_shim *shim,
		       struct ruxone_controller *controller, u8 client,
		       const char *model,
		       const struct ruxone_battery_state *state,
		       struct ruxone_battery **out)
{
	struct power_supply_config config = {};
	struct ruxone_battery *battery;
	struct usb_interface *intf;
	int err;

	if (!shim || !controller || !model || !state || !out)
		return -EINVAL;

	battery = kzalloc_obj(*battery, GFP_KERNEL);
	if (!battery)
		return -ENOMEM;

	intf = ruxone_shim_interface(shim);
	snprintf(battery->name, sizeof(battery->name), "ruxone-rx%dgip%u-battery",
		 ruxone_shim_index(shim), client);
	battery->model = model;
	battery->state = *state;
	battery->desc.name = battery->name;
	battery->desc.type = POWER_SUPPLY_TYPE_BATTERY;
	battery->desc.properties = ruxone_battery_props;
	battery->desc.num_properties = ARRAY_SIZE(ruxone_battery_props);
	battery->desc.get_property = ruxone_battery_get;
	config.drv_data = battery;

	battery->psy = power_supply_register(ruxone_controller_device(controller),
					     &battery->desc, &config);
	if (IS_ERR(battery->psy)) {
		err = PTR_ERR(battery->psy);
		kfree(battery);
		return err;
	}

	dev_info_ratelimited(&intf->dev, "client %u: battery %s registered\n", client,
			     battery->name);
	*out = battery;
	return 0;
}

/* Show @state and tell userspace. Process context, one caller at a time. */
void ruxone_battery_update(struct ruxone_battery *battery,
			   const struct ruxone_battery_state *state)
{
	WRITE_ONCE(battery->state.status, state->status);
	WRITE_ONCE(battery->state.level, state->level);
	WRITE_ONCE(battery->state.health, state->health);
	WRITE_ONCE(battery->state.present, state->present);
	power_supply_changed(battery->psy);
}

/* Unregister and free; waits for readers of the properties. */
void ruxone_battery_free(struct ruxone_battery *battery)
{
	if (!battery)
		return;

	power_supply_unregister(battery->psy);
	kfree(battery);
}
