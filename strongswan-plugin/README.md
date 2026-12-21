# archway-subnets strongSwan plugin

A FortiGate with `set mode-cfg enable` and `set ipv4-split-include <address or group>` sends its split-tunnel networks
in the IKEv2 configuration payload, as `INTERNAL_IP4_SUBNET` attributes. strongSwan has no client-side handler for
these attributes: it logs `handling INTERNAL_IP4_SUBNET attribute failed` and drops them. strongSwan routes only the
traffic selectors, so a FortiGate that agrees to `0.0.0.0/0` sends all traffic through the tunnel.

This plugin asks the gateway for `INTERNAL_IP4_SUBNET` and logs each network it gets as one line:

```
archway-subnet 10.20.0.0 255.255.0.0
```

The backend reads these lines from the `initiate` command's control log. It checks each value and routes only the
networks that are inside the negotiated traffic selectors. This happens only in "As pushed by the FortiGate" routing.
The plugin keeps no state and parses nothing beyond the attribute's fixed 8-byte length. The checks are in Rust, in
`charon::split_networks`, and are fuzzed with the `net_types` target.

The plugin is optional. If it isn't loaded, Archway logs that and routes the traffic selectors, as before.

## Version match

strongSwan 6.0.2 and newer load a plugin only if the plugin's version string is the same as the daemon's version, for
example `6.0.4`. Older versions don't check, but the plugin is still built against their headers. So:

- Build the plugin for the exact upstream strongSwan version of the machine it runs on.
- Rebuild it after an update that changes that version, for example a Fedora rebase. Distribution patch releases of
  the same upstream version, such as `6.0.4-1ubuntu3.2`, keep the version string and need no rebuild.

If the versions don't match, charon logs `plugin 'archway-subnets': failed to load - plugin version ... doesn't match`
and Archway falls back to the traffic selectors.

## Build

Requires a C compiler and the strongSwan source tarball of the installed version. Get the tarball from your
distribution, which checks it against its signed package index:

```bash
# Debian, Ubuntu (needs deb-src lines enabled)
apt-get source --download-only strongswan
strongswan-plugin/build.sh strongswan_*.orig.tar.*

# Fedora
dnf download --source strongswan
rpm2cpio strongswan-*.src.rpm | cpio -i '*.tar.*'
strongswan-plugin/build.sh strongswan-*.tar.*
```

The script extracts only the header files and writes a small `config.h` itself. It never runs strongSwan's
`configure` or build. The output is `target/strongswan-plugin/libstrongswan-archway-subnets.so`.

## Install

Copy the library into strongSwan's plugin directory. charon only loads plugins from there:

| Distribution | Plugin directory |
|---|---|
| Debian, Ubuntu | `/usr/lib/ipsec/plugins/` |
| Fedora | `/usr/lib64/strongswan/plugins/` |
| Arch | `/usr/lib/strongswan/plugins/` |

```bash
sudo install -m 644 target/strongswan-plugin/libstrongswan-archway-subnets.so /usr/lib/ipsec/plugins/
```

The plugin runs only in Archway's private charon, which loads it by name. The system strongSwan service doesn't load
it unless its own `load` list names it.

## FortiGate

The phase 1 settings that send the attribute:

```
config vpn ipsec phase1-interface
    edit <dial-up tunnel>
        set mode-cfg enable
        set ipv4-split-include <address or address group>
    next
end
```

No phase 2 selector changes are needed.
