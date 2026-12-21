/*
 * archway-subnets: a strongSwan plugin for Archway's private charon.
 *
 * strongSwan has no client-side handler for INTERNAL_IP4_SUBNET, so it drops the split-include networks a FortiGate
 * sends in its IKEv2 configuration payload (mode config). This plugin asks for them and logs each one as a single line,
 *
 *     archway-subnet <address> <netmask>
 *
 * which the backend reads from the `initiate` command's control log. It keeps no state and parses nothing beyond the
 * attribute's fixed length: the backend checks the values, and only routes those inside the negotiated traffic
 * selectors.
 *
 * Licensed under either of the Apache License, Version 2.0 or the MIT license, at your option.
 */

#include <daemon.h>
#include <plugins/plugin.h>

/* strongSwan >= 6.0.2 loads a plugin only if this matches its own version exactly */
const char *archway_subnets_plugin_version = VERSION;

typedef struct {
	plugin_t plugin;
	attribute_handler_t handler;
} private_plugin_t;

typedef struct {
	enumerator_t public;
	bool done;
} request_enumerator_t;

/* One request: INTERNAL_IP4_SUBNET with no value, which asks the gateway for its split networks. */
METHOD(enumerator_t, request_enumerate, bool,
	request_enumerator_t *this, va_list args)
{
	configuration_attribute_type_t *type;
	chunk_t *data;

	VA_ARGS_VGET(args, type, data);
	if (this->done)
	{
		return FALSE;
	}
	this->done = TRUE;
	*type = INTERNAL_IP4_SUBNET;
	*data = chunk_empty;
	return TRUE;
}

METHOD(attribute_handler_t, create_attribute_enumerator, enumerator_t*,
	attribute_handler_t *handler, ike_sa_t *ike_sa, linked_list_t *vips)
{
	request_enumerator_t *e;

	INIT(e,
		.public = {
			.enumerate = enumerator_enumerate_default,
			.venumerate = _request_enumerate,
			.destroy = (void*)free,
		},
	);
	return &e->public;
}

/* The value is a 4-byte address and a 4-byte netmask (RFC 7296, section 3.15.1). */
METHOD(attribute_handler_t, handle, bool,
	attribute_handler_t *handler, ike_sa_t *ike_sa,
	configuration_attribute_type_t type, chunk_t data)
{
	u_char *p = data.ptr;

	if (type != INTERNAL_IP4_SUBNET || data.len != 8)
	{
		return FALSE;
	}
	DBG1(DBG_CFG, "archway-subnet %u.%u.%u.%u %u.%u.%u.%u",
		 p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7]);
	return TRUE;
}

METHOD(attribute_handler_t, release, void,
	attribute_handler_t *handler, ike_sa_t *ike_sa,
	configuration_attribute_type_t type, chunk_t data)
{
	/* nothing was installed */
}

static bool register_handler(private_plugin_t *this, plugin_feature_t *feature,
							 bool reg, void *data)
{
	if (reg)
	{
		charon->attributes->add_handler(charon->attributes, &this->handler);
	}
	else
	{
		charon->attributes->remove_handler(charon->attributes, &this->handler);
	}
	return TRUE;
}

METHOD(plugin_t, get_name, char*,
	private_plugin_t *this)
{
	return "archway-subnets";
}

METHOD(plugin_t, get_features, int,
	private_plugin_t *this, plugin_feature_t *features[])
{
	static plugin_feature_t f[] = {
		PLUGIN_CALLBACK((plugin_feature_callback_t)register_handler, NULL),
			PLUGIN_PROVIDE(CUSTOM, "archway-subnets"),
	};
	*features = f;
	return countof(f);
}

METHOD(plugin_t, destroy, void,
	private_plugin_t *this)
{
	free(this);
}

plugin_t *archway_subnets_plugin_create()
{
	private_plugin_t *this;

	INIT(this,
		.plugin = {
			.get_name = _get_name,
			.get_features = _get_features,
			.destroy = _destroy,
		},
		.handler = {
			.handle = _handle,
			.release = _release,
			.create_attribute_enumerator = _create_attribute_enumerator,
		},
	);
	return &this->plugin;
}
