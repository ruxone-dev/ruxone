/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Interface between the Rust part of ruxone and its C shim.
 *
 * The shim carries the kernel interfaces the kernel's Rust API does not
 * offer yet: control transfers, bulk transfers, URBs, work items, module
 * parameters, input devices with force feedback, batteries, LEDs, HID
 * keyboards, sound cards and the status files of receivers and controllers. It holds no
 * protocol state; protocol decisions are made in Rust. The Rust side mirrors
 * these declarations in an `extern "C"` block (ruxone_main.rs); keep both in
 * sync.
 */
#ifndef RUXONE_SHIM_H
#define RUXONE_SHIM_H

#include <linux/types.h>

struct device;
struct usb_interface;
struct ruxone_shim;

/* URB status as seen by the Rust completion handler. */
enum ruxone_rx_status {
	RUXONE_RX_OK = 0,
	/* URB killed or unlinked, or the device is gone. */
	RUXONE_RX_GONE = 1,
	/* Protocol or stall error. */
	RUXONE_RX_FATAL = 2,
	/* Any other error. */
	RUXONE_RX_OTHER = 3,
};

/* Return bits of the completion handler; none of them: free the URB. */
#define RUXONE_RX_RESUBMIT 0x1u
/* Keep the URB and resubmit it from task context (clearing a halt first). */
#define RUXONE_RX_PARK 0x2u
/* With RUXONE_RX_PARK: wait about a second before the recovery. */
#define RUXONE_RX_SLOW 0x4u

/* First byte of a data frame's event record (see event.rs to_record()). */
#define RUXONE_EVENT_DATA 7
/* The same of the requests to associate and to pair. */
#define RUXONE_EVENT_ASSOCIATION 3
#define RUXONE_EVENT_PAIR_REQUEST 5

/* Size of one event record (see ruxone_shim_push()). */
#define RUXONE_EVENT_LEN 14
/* Largest data frame body queued with a record. */
#define RUXONE_BODY_MAX 2304
#define RUXONE_RECORD_MAX (RUXONE_EVENT_LEN + RUXONE_BODY_MAX)

/*
 * Called in URB completion (atomic) context; must not sleep. @data is valid
 * for @len bytes only during the call. Returns RUXONE_RX_* bits.
 */
typedef u32 (*ruxone_rx_fn)(const void *ctx, struct ruxone_shim *shim, u8 ep,
			    u32 status, int err, const u8 *data, u32 len);
/*
 * Called in process context from the event work. Returns the delay in ms
 * after which it wants to run again without new events, or 0 for none.
 */
typedef u32 (*ruxone_work_fn)(const void *ctx, struct ruxone_shim *shim);

u16 ruxone_shim_product(struct usb_interface *intf);
int ruxone_shim_new(struct usb_interface *intf, const void *ctx,
		    ruxone_rx_fn rx, ruxone_work_fn work,
		    struct ruxone_shim **out);
int ruxone_shim_control_in(struct ruxone_shim *shim, u8 request, u16 value,
			   u16 index, u8 *data, u16 len, u32 timeout_ms);
int ruxone_shim_control_out(struct ruxone_shim *shim, u8 request, u16 value,
			    u16 index, const u8 *data, u16 len,
			    u32 timeout_ms);
int ruxone_shim_bulk_out(struct ruxone_shim *shim, u8 ep, const u8 *data,
			 u32 len, u32 timeout_ms);
int ruxone_shim_start_in(struct ruxone_shim *shim, u8 ep, u32 buf_len,
			 u32 count);
u32 ruxone_shim_in_flight(struct ruxone_shim *shim, u8 ep);
u32 ruxone_shim_in_parked(struct ruxone_shim *shim, u8 ep);
u32 ruxone_shim_in_recoveries(struct ruxone_shim *shim, u8 ep);
u32 ruxone_shim_in_halts_cleared(struct ruxone_shim *shim, u8 ep);
void ruxone_shim_kill_in(struct ruxone_shim *shim);
void ruxone_shim_inject_in_error(struct ruxone_shim *shim, int err);
bool ruxone_shim_push(struct ruxone_shim *shim, const u8 *rec,
		      const u8 *body, u32 body_len);
u32 ruxone_shim_pop(struct ruxone_shim *shim, u8 *out);
u32 ruxone_shim_dropped(struct ruxone_shim *shim);
void ruxone_shim_start_events(struct ruxone_shim *shim);
void ruxone_shim_stop(struct ruxone_shim *shim);
void ruxone_shim_free(struct ruxone_shim *shim);
u64 ruxone_shim_now_ms(void);
u32 ruxone_shim_param_channel(void);
u32 ruxone_shim_param_idle_timeout(void);
const char *ruxone_shim_param_radio_address(void);
bool ruxone_shim_param_test_events(void);
u32 ruxone_shim_param_test_gip(void);
const char *ruxone_shim_param_test_pads(void);
u32 ruxone_shim_param_test_busy(void);
int ruxone_shim_param_test_in_error(void);
u32 ruxone_shim_param_test_start_errors(void);
bool ruxone_shim_param_test_auth_fail(void);

void ruxone_shim_kick(struct ruxone_shim *shim);

/* What the receivers know of each other. */
u16 ruxone_shim_channels_elsewhere(struct ruxone_shim *shim);
bool ruxone_shim_take_channels(struct ruxone_shim *shim, u16 channels,
			       u16 seen);
int ruxone_shim_set_address(struct ruxone_shim *shim, const u8 *address);
void ruxone_shim_clear_address(struct ruxone_shim *shim);
const char *ruxone_shim_port(struct ruxone_shim *shim);

/* Where the system is going. Mirrors Going in ruxone_main.rs. */
enum ruxone_going {
	RUXONE_GOING_ON = 0,
	RUXONE_GOING_OFF = 1,
	RUXONE_GOING_TO_SLEEP = 2,
	RUXONE_GOING_TO_HIBERNATE = 3,
};

u32 ruxone_shim_going(struct ruxone_shim *shim);
void ruxone_shim_controllers_off(struct ruxone_shim *shim);
bool ruxone_shim_may_wake(struct ruxone_shim *shim);
void ruxone_shim_start_over(struct ruxone_shim *shim);
int ruxone_shim_reset_port(struct ruxone_shim *shim);
struct usb_interface *ruxone_shim_interface(struct ruxone_shim *shim);
int ruxone_shim_index(struct ruxone_shim *shim);
void ruxone_shim_retire(struct ruxone_shim *shim);
void ruxone_shim_start(struct ruxone_shim *shim);
bool ruxone_shim_stopping(struct ruxone_shim *shim);

/*
 * Status files (ruxone_receiver.c): the class /sys/class/ruxone and one
 * device rx<receiver> per bound receiver. Writing its "restart" file calls
 * ruxone_shim_start().
 */
struct ruxone_receiver;

/* Mirrors status::State; the starting state is set by the C side only. */
enum ruxone_receiver_state {
	RUXONE_RECEIVER_STARTING = 0,
	RUXONE_RECEIVER_READY = 1,
	RUXONE_RECEIVER_NO_FIRMWARE = 2,
	RUXONE_RECEIVER_ERROR = 3,
};

/* Mirrors ReceiverStatus in ruxone_main.rs (#[repr(C)]). */
struct ruxone_receiver_status {
	/* Constant strings of the module, or NULL for none. */
	const char *detail;
	const char *firmware_name;
	/* enum ruxone_receiver_state */
	u8 state;
	/* 0 unless ready */
	u8 channel;
	/* firmware_sha256 is valid. */
	bool firmware_loaded;
	u8 firmware_sha256[32];
};

int ruxone_class_register(void);
void ruxone_class_unregister(void);
int ruxone_receiver_new(struct ruxone_shim *shim, struct ruxone_receiver **out);
void ruxone_receiver_begin(struct ruxone_receiver *rx);
void ruxone_receiver_update(struct ruxone_receiver *rx,
			    const struct ruxone_receiver_status *status);
void ruxone_receiver_heard(struct ruxone_receiver *rx);
void ruxone_receiver_set_channel(struct ruxone_receiver *rx, u8 channel);
void ruxone_receiver_set_pairing(struct ruxone_receiver *rx, u64 until);
int ruxone_receiver_take_pairing(struct ruxone_receiver *rx);
struct device *ruxone_receiver_device(struct ruxone_receiver *rx);
void ruxone_receiver_free(struct ruxone_receiver *rx);
void ruxone_shim_begin_start(struct ruxone_shim *shim);
void ruxone_shim_set_status(struct ruxone_shim *shim,
			    const struct ruxone_receiver_status *status);
void ruxone_shim_heard(struct ruxone_shim *shim);
void ruxone_shim_set_channel(struct ruxone_shim *shim, u8 channel);
void ruxone_shim_set_pairing(struct ruxone_shim *shim, u64 until);
int ruxone_shim_take_pairing(struct ruxone_shim *shim);
struct device *ruxone_shim_receiver_device(struct ruxone_shim *shim);

/*
 * Controllers (ruxone_controller.c): one device rx<receiver>gip<client> per
 * associated controller, below its receiver's. The input device, battery and
 * light registered for it are its children and must go first.
 */
struct ruxone_controller;

/* Mirrors status::ControllerState. */
enum ruxone_controller_state {
	RUXONE_CONTROLLER_CONNECTING = 0,
	RUXONE_CONTROLLER_AUTHENTICATING = 1,
	RUXONE_CONTROLLER_CONNECTED = 2,
	RUXONE_CONTROLLER_FAILED = 3,
};

/* Mirrors battery::Kind. */
enum ruxone_battery_type {
	RUXONE_BATTERY_TYPE_UNKNOWN = 0,
	RUXONE_BATTERY_TYPE_NONE = 1,
	RUXONE_BATTERY_TYPE_STANDARD = 2,
	RUXONE_BATTERY_TYPE_RECHARGEABLE = 3,
};

/* Mirrors status::SerialState. */
enum ruxone_serial_state {
	RUXONE_SERIAL_PENDING = 0,
	RUXONE_SERIAL_KNOWN = 1,
	RUXONE_SERIAL_NONE = 2,
};

/* Longest serial number of a controller (gip::SERIAL_MAX). */
#define RUXONE_SERIAL_MAX 32

/* Mirrors status::ControllerStatus (#[repr(C)]). */
struct ruxone_controller_status {
	/* From the announce; 0 before it. */
	u16 vendor;
	u16 product;
	/* Major, minor, build and revision. */
	u16 firmware[4];
	u16 hardware[4];
	/* enum ruxone_controller_state */
	u8 state;
	/* enum ruxone_battery_type */
	u8 battery_type;
	/* The controller announced itself: the fields from that are valid. */
	bool announced;
	/* enum ruxone_serial_state */
	u8 serial_state;
	/* Its link is encrypted with a key it proved to have. */
	bool authenticated;
};

/*
 * The rumble settings and the tests asked for; mirrors gamepad::RumbleFiles
 * (#[repr(C)]).
 */
struct ruxone_controller_rumble {
	/* With @triggers: run the trigger motors at these levels for so long. */
	u16 milliseconds;
	u8 left;
	u8 right;
	/* Strength of a game's rumble, 0..100 percent. */
	u8 strength;
	/* A game's rumble plays on the trigger motors too. */
	bool follow;
	/* The tests were asked for and not taken yet. */
	bool test;
	bool triggers;
};

int ruxone_controller_new(struct ruxone_shim *shim, u8 client, bool paired,
			  struct ruxone_controller **out);
struct device *ruxone_controller_device(struct ruxone_controller *controller);
void ruxone_controller_update(struct ruxone_controller *controller,
			      const struct ruxone_controller_status *status);
void ruxone_controller_set_serial(struct ruxone_controller *controller,
				  const u8 *serial, u32 len);
void ruxone_controller_take_rumble(struct ruxone_controller *controller,
				   struct ruxone_controller_rumble *rumble);
bool ruxone_controller_chatpad(struct ruxone_controller *controller);
bool ruxone_controller_take_disconnect(struct ruxone_controller *controller);
void ruxone_controller_free(struct ruxone_controller *controller);

/*
 * Input devices (ruxone_input.c): one per gamepad, with the memoryless
 * force-feedback helper for FF_RUMBLE. The FF callback only stores the
 * combined magnitudes and kicks the event work, which reads them with
 * ruxone_input_take_rumble() and sends the GIP rumble packet.
 */
struct ruxone_input;

/* One absolute axis; mirrors gamepad::AbsAxis (#[repr(C)]). */
struct ruxone_input_abs {
	u16 code;
	s32 minimum;
	s32 maximum;
	s32 fuzz;
	s32 flat;
};

int ruxone_input_new(struct ruxone_shim *shim,
		     struct ruxone_controller *controller, u8 client,
		     const char *name, u16 bustype, u16 vendor, u16 product, u16 version,
		     const u16 *keys, u32 nkeys,
		     const struct ruxone_input_abs *axes, u32 naxes,
		     bool rumble, struct ruxone_input **out);
void ruxone_input_event(struct ruxone_input *input, u16 type, u16 code,
			s32 value);
void ruxone_input_sync(struct ruxone_input *input);
bool ruxone_input_take_rumble(struct ruxone_input *input, u16 *strong,
			      u16 *weak);
void ruxone_input_free(struct ruxone_input *input);

/*
 * Batteries (ruxone_battery.c): one power supply device per gamepad, named
 * ruxone-rx<receiver>gip<client>-battery.
 */
struct ruxone_battery;

enum ruxone_battery_health {
	RUXONE_BATTERY_UNKNOWN = 0,
	RUXONE_BATTERY_GOOD = 1,
	RUXONE_BATTERY_FAILURE = 2,
};

/* Mirrors battery::Battery (#[repr(C)]). */
struct ruxone_battery_state {
	/* POWER_SUPPLY_STATUS_* */
	u8 status;
	/* POWER_SUPPLY_CAPACITY_LEVEL_* */
	u8 level;
	/* enum ruxone_battery_health */
	u8 health;
	bool present;
};

int ruxone_battery_new(struct ruxone_shim *shim,
		       struct ruxone_controller *controller, u8 client,
		       const char *model,
		       const struct ruxone_battery_state *state,
		       struct ruxone_battery **out);
void ruxone_battery_update(struct ruxone_battery *battery,
			   const struct ruxone_battery_state *state);
void ruxone_battery_free(struct ruxone_battery *battery);

/*
 * Guide lights (ruxone_led.c): one LED class device per gamepad, named
 * ruxone-rx<receiver>gip<client>:white:status. Setting it stores the wanted
 * light and kicks the event work, which reads it with ruxone_led_take().
 */
struct ruxone_led;

/* GIP LED modes (xone gip_led_mode). */
enum ruxone_led_mode {
	RUXONE_LED_OFF = 0x00,
	RUXONE_LED_SOLID = 0x01,
	RUXONE_LED_FAST_BLINK = 0x02,
	RUXONE_LED_SLOW_BLINK = 0x03,
	RUXONE_LED_CHARGING_BLINK = 0x04,
	RUXONE_LED_RAMP = 0x0d,
};

int ruxone_led_new(struct ruxone_shim *shim,
		   struct ruxone_controller *controller, u8 client,
		   struct ruxone_led **out);
bool ruxone_led_take(struct ruxone_led *led, u8 *mode, u8 *brightness);
void ruxone_led_free(struct ruxone_led *led);

/*
 * Keyboards (ruxone_hid.c): one HID device per Chatpad plugged into a
 * controller, a child of the controller's device.
 */
struct ruxone_hid;

/* Mirrors HidId in ruxone_main.rs (#[repr(C)]). */
struct ruxone_hid_id {
	u16 vendor;
	u16 product;
	u16 version;
	u8 country;
};

int ruxone_hid_new(struct ruxone_shim *shim,
		   struct ruxone_controller *controller, u8 client,
		   u8 accessory, const char *name,
		   const struct ruxone_hid_id *id, const u8 *descriptor,
		   u32 descriptor_len, struct ruxone_hid **out);
void ruxone_hid_report(struct ruxone_hid *hid, const u8 *data, u32 len);
void ruxone_hid_free(struct ruxone_hid *hid);

/*
 * Headset sound (ruxone_sound.c): one ALSA card per headset that runs, a child
 * of the controller's device.
 */
struct ruxone_sound;

/* Time between two packets of samples (headset::INTERVAL_MS). */
#define RUXONE_SOUND_INTERVAL_MS 8

/*
 * Mixer controls: volume (0..100) and switch (1: on) of the speakers, then of
 * the microphone.
 */
#define RUXONE_SOUND_CONTROLS 4

/* Mirrors headset::Levels (#[repr(C)]). */
struct ruxone_sound_levels {
	u8 value[RUXONE_SOUND_CONTROLS];
	/* The headset lets the host change it. */
	bool writable[RUXONE_SOUND_CONTROLS];
};

/* Signed 16-bit samples; mirrors SoundFormat (#[repr(C)]). */
struct ruxone_sound_format {
	u32 rate;
	u32 channels;
	/* Bytes of one interval. */
	u32 interval;
};

/*
 * test_gip: called after each packet with the GIP packet that was sent, in
 * softirq context; must not sleep.
 */
typedef void (*ruxone_sound_test_fn)(const void *ctx, struct ruxone_shim *shim,
				     u8 client, const u8 *packet, u32 len);

/* Mirrors SoundSetup (#[repr(C)]). */
struct ruxone_sound_setup {
	/*
	 * The USB message with one interval of samples for the headset. The
	 * GIP packet in it ends with the samples.
	 */
	const u8 *message;
	u32 message_len;
	u32 packet_at;
	/* Where its sequence number goes: 1..255, one more each time. */
	u32 sequence_at;
	u32 samples_at;
	struct ruxone_sound_format play;
	/* All 0: the microphone stays off, the card only plays. */
	struct ruxone_sound_format record;
	/* NULL but for a simulated headset. */
	ruxone_sound_test_fn test;
	/* Endpoint for the messages. */
	u8 ep;
	u8 client;
	/* The headset's GIP client id. */
	u8 headset;
	/* Nothing is sent (test_gip). */
	bool off_air;
};

struct ruxone_sound __rcu **ruxone_shim_sound(struct ruxone_shim *shim,
					      u8 client);
int ruxone_sound_new(struct ruxone_shim *shim, const void *ctx,
		     struct ruxone_controller *controller,
		     const struct ruxone_sound_setup *setup,
		     const struct ruxone_sound_levels *levels,
		     struct ruxone_sound **out);
int ruxone_sound_running(struct ruxone_shim *shim, u8 client, bool protected);
void ruxone_sound_samples(struct ruxone_shim *shim, u8 client, const u8 *data,
			  u32 len);
void ruxone_sound_volume(struct ruxone_sound *s,
			 const struct ruxone_sound_levels *levels);
u32 ruxone_sound_take(struct ruxone_sound *s, u8 *value);
bool ruxone_sound_used(struct ruxone_sound *s);
void ruxone_sound_free(struct ruxone_sound *s);

#endif /* RUXONE_SHIM_H */
