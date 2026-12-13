# remote runner — install + operate

The runner is a paired peer running `softfig-runnerd` as a **system** service
under its own `softfig-runner` uid (spec `remote-runner` §3). It holds a
delegated runner key — an X25519 transport static + Ed25519 attest key, bound
to the device by a certificate the device identity signs — and an `accept.toml`
allowlist of requesters written through an admin socket that only the owner uid
may reach.

> **Status (2026-10-18, slice 007):** the identity + install skeleton below
> shipped in slice 002; job transport, sandboxing, the wire frames and the
> requester surface landed in slices 003–007, so a job now runs end-to-end.
> The requester side (how to run a job) is in
> [`remote-runner-usage.md`](remote-runner-usage.md). The laptop install and
> the two-device smoke remain the human's root step (slices 001/002/008).

## Install (the human's root step)

Run these on the runner device (`sillyguy76`), as root or with sudo. **Rollback
is last, fenced separately** — undo it only if the install misbehaves.

```sh
# 1. Build + install the daemon AND its three sandbox helpers, side by side:
#    runnerd resolves the softfig-sandbox-* helpers next to its own binary
#    (SandboxBinaries::next_to_runnerd), so a lone softfig-runnerd cannot run a job.
cargo build --release --workspace
install -Dm0755 target/release/softfig-runnerd /usr/local/bin/softfig-runnerd
install -Dm0755 target/release/softfig-sandbox-init    /usr/local/bin/softfig-sandbox-init
install -Dm0755 target/release/softfig-sandbox-forward /usr/local/bin/softfig-sandbox-forward
install -Dm0755 target/release/softfig-sandbox-collect /usr/local/bin/softfig-sandbox-collect

# 2. Create the softfig-runner system user (no login shell).
install -Dm0644 packaging/sysusers.d/softfig-runner.conf /etc/sysusers.d/softfig-runner.conf
systemd-sysusers

# 3. Create the state root /var/lib/softfig-runner (0700, owned by the runner).
#    The admin socket is NOT in it: the unit's RuntimeDirectory= makes
#    /run/softfig-runner/ (0755) for admin.sock, so the owner uid can reach it.
install -Dm0644 packaging/tmpfiles.d/softfig-runner.conf /etc/tmpfiles.d/softfig-runner.conf
systemd-tmpfiles --create

# 4. Install + enable the unit. Set --owner-uid to the laptop owner's uid first
#    (`id -u <owner>`); the shipped default is 1000.
install -Dm0644 packaging/systemd/softfig-runnerd.service /etc/systemd/system/softfig-runnerd.service
systemctl daemon-reload
systemctl enable --now softfig-runnerd

# 5. Issue the certificate + grant the tablet (needs the garden unlocked).
softfig runner enable
softfig runner grant <tablet-fingerprint-or-name>
```

**Rollback** — only if the install breaks something (e.g. the unit fails to
start and you want it gone):

```sh
systemctl disable --now softfig-runnerd
rm /etc/systemd/system/softfig-runnerd.service
rm /usr/local/bin/softfig-runnerd /usr/local/bin/softfig-sandbox-init /usr/local/bin/softfig-sandbox-forward /usr/local/bin/softfig-sandbox-collect
rm /etc/sysusers.d/softfig-runner.conf
rm /etc/tmpfiles.d/softfig-runner.conf
systemd-sysusers  # re-reads; the account stays until you userdel it
userdel softfig-runner
rm -rf /var/lib/softfig-runner
```

## Operate

```
softfig runner status                     # certificate expiry + accepted requesters
softfig runner enable                     # generate keys + issue the certificate
softfig runner renew                      # re-issue (new serial + window), revoking the superseded serial
softfig runner revoke-cert                # sign + store a revocation for the serial
softfig runner grant <peer>               # allow a ring peer (reads the ring)
softfig runner revoke <peer>              # remove + purge that peer
softfig runner apply                      # copy config/runner.toml [serve] -> serve.toml
softfig runner purge                      # clear mirrors, caches + cargo homes
softfig runner toolchain list             # toolchains [serve] declares
softfig runner toolchain add <spec>       # prints the root command (rustup as runner)
```

A job builds with the toolchain its tree pins (`rust-toolchain(.toml)`), or
with the runner's default when the tree pins none. A `RUSTUP_TOOLCHAIN` in the
job's `env` is dropped, so the attestation and the target cache always describe
the toolchain that built.

A runner certificate lasts **14 days**, and a requester refuses a longer one.
Run `softfig runner renew` about every two weeks with the laptop's garden
unlocked. A runner whose certificate has lapsed stops serving, and jobs fall
back to local. Nothing reminds you yet.

Revocation is **pull-only**: the runner presents its signed revocations in the
handshake, and nothing pushes them to ring peers. A requester that only ever
reaches a thief holding stolen runner keys does not hear of the revocation, and
trusts that certificate until it expires (at most 14 days).

`enable`/`renew`/`revoke-cert` need the garden unlocked (keeperd signs with the
device identity). `apply` reads the garden's `config/runner.toml` `[serve]`
table through keeperd; add that table before applying:

```toml
# config/runner.toml (runner device)
[serve]
enabled = true
max_jobs = 1
cpu_weight = 20
nice = 10
io_class = "idle"
memory_max = "8G"
tasks_max = 4096
time_max = "60m"
scratch_max = "20G"
cache_max = "60G"
on_battery = "allow"
on_battery_caps = { cpu_weight = 10, memory_max = "4G", tasks_max = 2048, time_max = "20m" }
toolchains = ["rust"]
egress = ["index.crates.io", "static.crates.io", "crates.io", "github.com", "codeload.github.com"]
```

`scratch_max` also bounds the source-bundle upload: the bundle is written into
the job's scratch dir, so a requester that streams more than `scratch_max` bytes
is cut off and the job reads as lost. The whole transfer is also limited to 30
minutes (a compiled-in default, not a `[serve]` key), so a requester that
trickles bytes cannot hold an admission slot indefinitely.

`cache_max` is one budget for what the runner keeps between jobs: the target
caches (`cache/`), the source mirrors (`repos/`) and the cargo homes
(`cargo/`). When a job ends and the total is over, the least-recently-used
entries are removed until it fits; the next job that needs one rebuilds it (a
mirror by sending the full source again). A requester with another job under way
keeps its entries.

## Hardening (provisional)

`packaging/systemd/softfig-runnerd.service` carries a **provisional** hardening
set. The exact directive set is settled by slice 001's laptop probe (spec §15
"systemd directive set"), still pending — see the unit's header comment and the
milestone's slice 001 `## Deferred verification`.

## Where untrusted input is parsed

Everything runnerd derives from requester-supplied bytes runs inside a
`softfig-sandbox` bwrap profile, never in the long-lived service (spec §4.4, §7.1):

- **git** (negotiate, ingest, verify, materialize) runs in a short-lived
  `<job-unit>-src` transient unit via `softfig-runnerd --source-step`; each git
  call is its own bwrap that cannot see `keys/` or `accept.toml`.
- **skeleton extraction** runs `softfig-runnerd --sandbox-skeleton` (the runnerd
  binary itself, bound read-only) with the tree read-only and one writable
  output directory. No extra binary needs installing.
- **the toolchain probe** (`rustc -vV`) runs under a bare profile with the
  toolchain and nothing else.
