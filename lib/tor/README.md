# Tor nodes

`almagest/TorDriver` owns one Tor client through `tor-driver`. It has one
right-directed `out` Network input. Its menu creates isolated Tor client
Networks and listen-only v3 onion-service Networks.

Pasta's native On/Off switch controls the runtime. New nodes start On. Off
withdraws outputs and cancels startup, readiness, and outbound work. Process
shutdown uses the same serialization as startup, outside the workspace lock. A
rapid Off/On sequence starts only the latest desired runtime after the old
process closes. Links, configuration, and saved secret selectors remain intact.
Configuration and secret changes while Off do not start a process. Legacy
`configuration.enabled` values migrate to `On`; an explicit `On` value wins.

The node has no direct process or filesystem access. It requests the owner slot
`tor`, template `tor`, and program `tor` from Almagest's `gobox` sandbox
service. For obfs4 bridges, the node completes the handshake with the built-in
client through the attached outbound Network. Protected sandbox policy maps
these logical IDs to executable images, child identity, storage, resource
limits, and isolation mode. The node cannot fall back to host execution.

The daemon can create this policy at startup from programs on its host `PATH`.
Set protected `Sandbox.DiscoverSystemPrograms` to `true`, or pass
`--discover-system-programs`. Discovery is off by default. It resolves `tor`.
Explicit protected program and template entries take precedence over generated
entries.

Automatic discovery is best effort. A missing executable, unreadable ELF record,
or missing runtime library does not stop the daemon and does not affect
unrelated nodes or explicit sandbox templates. The daemon records the failure on
the affected generated capability. `TorDriver` shows that error when it tries to
use the capability.

On Linux, discovery reads the executable's ELF metadata without running it. The
generated profile includes the dynamic loader, the complete linked-library
closure, and available Tor `geoip` data as exact read-only mappings. Absolute
RUNPATH entries are retained, so content-addressed layouts such as `/nix/store`
work in the private filesystem. The profile does not expose a complete host
library directory. On Windows, the native profile starts the discovered image
with the qualified write-restricted Low-integrity token and Job Object boundary.
Reads use the filtered daemon identity, which lets Tor load its sibling DLLs and
initialize Windows CryptoAPI. Filesystem writes also require the stable instance
SID and are limited to the protected temporary and persistent roots.

The generated template supports sandbox mode `off`, `auto`, and `strict`. `off`
selects direct execution. On qualified Linux hosts, `auto` and `strict` select
the full Linux boundary. On Windows they select the documented native Windows
profile. Windows `strict` requires every mandatory native protection; it fails
before launch if one cannot be applied. Windows `auto` applies all available
compatible protections and continues when an optional protection is unavailable.
Both modes report the native profile's filesystem-view and private network OS
exclusions.

A minimal protected program definition uses the two required path inputs from
tor-driver:

```hujson
"Programs": {
  "tor": {
    "Executable": "/usr/bin/tor",
    "Builder": "fixed-v1",
    "Inputs": {
      "defaults-torrc": {"Kind": "path", "Required": true},
      "torrc": {"Kind": "path", "Required": true},
    },
    "Arguments": [
      {"Literal": "--defaults-torrc"}, {"Input": "defaults-torrc"},
      {"Literal": "-f"}, {"Input": "torrc"},
    ],
  },
},
"Templates": {
  "tor": {
    "AllowedClasses": ["almagest/TorDriver"],
    "Programs": ["tor"],
    "RuntimeProfile": "linux-landlock-v1",
    "Linux": {"UID": 65534, "GID": 65534},
  },
},
```

Use the platform-qualified runtime profile and limits that match the daemon
deployment.

## WebTunnel program

A WebTunnel bridge registers the managed program ID `webtunnel`. Configure these
entries in the protected sandbox policy together with the Tor arguments and
inputs shown above:

- Set `Programs.webtunnel` to a fixed program definition, for example
  `{"Executable": "/usr/bin/lyrebird", "Builder": "fixed-v1"}`.
- Include `webtunnel` in `Programs.tor.Descendants` and include both `tor` and
  `webtunnel` in `Templates.tor.Programs`.
- In a private filesystem, map the TLS CA bundle and any required shared
  libraries as read-only inputs. For example, mount the system CA bundle at
  `/etc/ssl/certs/ca-certificates.crt`.

Allow enough virtual address space for Tor and the Go runtime. The Linux e2e
case uses an 8 GiB sandbox memory limit.

Use a Lyrebird build with WebTunnel and upstream SOCKS5 proxy support. The
standalone WebTunnel client v0.0.7 rejects the upstream proxy that Tor supplies.
The graph can select a WebTunnel bridge and its connection settings. Executable
paths and child process permissions come from protected policy. Plain and obfs4
bridges work without a WebTunnel program definition.

Private service keys and client authorization keys use node-scoped Almagest
secrets. Generated selectors are saved only after durable node configuration
persistence succeeds.

Runtime rebuilds, readiness, outbound replacement, events, and shutdown use
generation checks. A stale completion cannot publish outputs or mark a newer
runtime ready. Detaching `out` blocks Tor relay traffic. Reattaching it uses
tor-driver's live outbound replacement and does not restart Tor.
