# Embed API

An embedder links `krb5-kdc` and `krb5-admin` as libraries, with `krb5-config`,
`krb5-types`, `krb5-crypto` and `krb5-log` for the profile, names, keys and log, and
drives the KDC and kadmind in its own process. This page is the whole surface it
needs. A default build carries the daemon runtime (`daemon`, on by default) and not
the test fixtures (`test-hooks`, off), so an embedder takes `krb5-kdc` and
`krb5-admin` with `default-features = false`.

This page is as of v1.3.1. The host's side of the contract is in [host-contract.md](host-contract.md).

## New in 1.3.1

All additive.

**KDC events.** A store's `KdcAudit` gets three more `AuditState` fields. `error_code` is the
KRB-ERROR's number (24, 7, 13), `None` in the seed call and on success. `ticket_client` and
`ticket_client_realm` name a TGS request's header-ticket client, on success too. `tkt_renewed`
is set only on success, so a refused renewal shows only in `kdc_options`. The peer is `cl_addr`
and `cl_port`, as before.

**Admin events.** `Kadmind::with_events(Arc<dyn AdminEvents>)` sends one `AdminEvent` per kadm5
operation (`kadm5_init` included, iprop not) and per kpasswd request past its AP-REQ: `service`,
`op`, `client`, `target`, `peer`, `code` and `outcome`. `Denied` is our own rights check (the ACL,
INITIAL, the changepw service, lockdown), `HostRefused` the host store's `Denied` or `Refused`,
whose `KADM5_AUTH_*` codes can match ours, `Done` success, and `Failed` the rest. A lookup that
fails before the rights check logs no line, as MIT's, but sends `Failed` with `KADM5_UNK_PRINC`. A
request refused before a client is known (GSS, an AP-REQ) sends none. The sink runs inline on the
serving thread, before the reply, so it must not block or call back into the store. A panic in it
is caught and changes no reply, under `panic = "unwind"` only. Only `Kadmind::serve` installs it;
`kadm5_handle_rpc` and `serve_kadm5_conn` send none. `WriteIntent.peer` is the client's address
from kadmind and kpasswd, `None` from an embedder's own call.

**Stop.** `serve_all_with(store, udp, tcp, &Shutdown, KdcServeOptions, log)` serves the KDC and
wakes on the `Shutdown`'s pipe, as `Kadmind::serve` does; `serve_all_until` still polls its
flag. On a stop each loop returns after the batch in hand, a request already in dispatch runs
to its end (Rust can't preempt it), and open streams are dropped, not drained. A host that must
bound its stop joins with its own deadline (`JoinHandle::is_finished`) and gives the thread up.
A thread given up keeps what its request holds:

- the store's lock: the KDC's read guard for a whole request, kadmind's write guard for a whole
  write, the host's `commit_change` included. std's `RwLock` prefers writers on Linux, so a
  stuck reader and one waiting writer stop every new reader: after a timed join, an exit path
  must not take the store's lock;
- the host's own resources in the call or an OTP verify, such as a pooled connection or a host
  lock: close pools with a limit, and give the host's blocking calls their own timeouts;
- its listening sockets, so a rebind waits for the thread.

kerber-rust holds no process-wide lock across a host call, and with iprop off its only threads, the
OTP workers, are detached. The KDC's teardown no longer waits for the store's write guard.

**Idle limits.** Both are off by default, as in MIT. `KdcServeOptions.idle_timeout` covers the
KDC's TCP: a request must arrive whole within that long of the accept, and a reply that makes no
progress for that long is dropped. `Kadmind::with_unauth_idle_timeout` does the same for kpasswd's
TCP, and closes a kadm5 RPC connection whose GSS context isn't established after that long with no
byte. A signed-in `kadmin` session keeps `ServeLimits.idle_timeout`, and the 35 s per-record
deadline stays. A close logs "TCP connection timed out, dropping fd N from ADDR" at info, or "RPC
record timed out, …" for kadm5. 35 s, the record deadline, suits both; the lab cell runs at 5 s.

**kpasswd over UDP.** A datagram whose AP-REQ doesn't decode gets no answer, against reflection
(stricter than MIT: [mit-deviations.md](../mit-deviations.md)). Over TCP, or when the AP-REQ
decodes and then fails, the answer is still result 3.

**Logs.** A failed decode or decrypt in the libraries logs at debug, since most are a peer's. Our
own stored data that fails (a key, the database, a dump, an iprop update) logs a `krb5-kdc` error
where it's read ([logging.md](../logging.md)).

## New in 1.3.0

All additive, except that `Acl` equality now also compares each line's number and text.
**ACL text.** `Acl::parse_located(bytes, realm, fname)` stops at the first bad
line, as kadmind does; `Acl::check_all(bytes, realm)` skips each bad logical line and goes on, is
empty exactly when `parse_located` succeeds, and starts with its error when `fname` is empty
(a restrictions message names the file). An `AclSyntaxError` gives
`lineno()` and `last_lineno()` (1-based physical lines, comments and blank lines counted, so a `\`
continuation spans both), `line()`, `message()` (`None` is MIT's plain syntax error) and
`located(fname)`, MIT's own text. A NUL byte cuts its line short, as MIT's reading does, and line
numbers drift after one: refuse NUL first.

**Entries.** `Acl::entries()` gives each `AclEntry` with its span and its `client()`, `ops()`,
`target()` and `restrictions_text()` as written, `restrictions()`, and `permits(op)`; `*` and `x`
grant every op but `Extract`. `Acl::deciding(actor, target)` is MIT's `find_entry`: the first line
matching both names, whatever its ops, so `allows(a, op, t)` is
`deciding(a, t).is_some_and(|e| e.permits(op))`. A target that doesn't parse counts as none there.
`Acl::shadowed()` lists `(line, by_line)` when an earlier line matches every request the later one
does: each of its client and target is absent, `*`, or has as many components, each `*` or equal,
with the realm `*` or equal. A back-reference in the earlier target counts only for an identical
line, and two lines together never count. It is silent on what it can't prove.

**Live swap.** `Kadmind::acl_slot()` gives an `AclSlot` unless `[plugins] kadm5_auth` drops `acl`;
take it before `serve`. Each kadmin RPC and kpasswd request reads one ACL from start to end:
`replace(acl)` serves from the next one, an open session's next call included, and a request
already running when `replace` returns finishes on the old ACL. `current()` is the ACL in use. The
other modules keep their order. The kadmind daemon keeps MIT's rule that an ACL change takes a
restart.

## New in 1.2.4

Two changes break hosts: `TgsQuestion.client` is a `TgsClient` (`Found`, `NoEntry` or
`ReadFailed`; `principal()` gives the entry), and `WriteIntent` is `#[non_exhaustive]`, built
with `WriteIntent::new`. `WriteIntent.keysalts` holds the key/salt list a kadmin client sent with
`-e`, as sent; it is empty without one. `PrincipalStore::change_as_kept` is `change_as` that
leaves the host's prepared token in place when no commit runs, so the token reaches the commit
that writes, a rerun under the lock included. `OtpVerifyRequest` gains `armor_client` and
`armor_realm`, and `PreauthRock` gains `armor_client`. A debug line logs each `WriteIntent`
(password hidden) as the host's commit gets it. The two write shapes are in
[password-interface.md](password-interface.md).

## New in 1.2.3

`KerberosStore::commit` is replaced by `commit_change(HostChange)` (breaking) and gains
`prepare`. New in `krb5_kdc`: `host::{WriteIntent, Operation, Caller, RowChange, HostChange,
HostPrepared, TargetPeek, Denial}`, `KerberosStoreError::Denied`, `PrincipalStore::{change_as,
defer_postcommit, target_peek, has_host, set_host_owned_in, host_full_change}`,
`Principal::host_owned`, the `HostAdmission` trait with `PluginSet::set_host_admission`, and
`change_password_shared_committing_then` and `create_password_shared_committing_then`, which run
the host's `edit` once in the same change, after the keys or the create, and its `checks` before
the plan and again under the lock; `load_dump_with_stash_path`, which reads the stash from its
file so the host never holds the master key; and `Error::BootstrapMarkerWithoutStash`.
`Policy::default_realm`, from `[libdefaults] default_realm`, names the realm of a kadm5 principal
sent without one (MIT's rule); with none set it is the served realm.
Details: [host-contract.md](host-contract.md).

## New in 1.2.2

Additions only; no existing signature changed.

- **Host store** (`krb5_kdc::host`): the `KerberosStore` trait (`load`, `commit_change` of a
  `HostChange`, and `prepare`), its row types, `HostPaths`, `SealKey`, `RecordError`, `MemoryRealm` (an
  in-memory host) and `conformance::run` or `run_own` (the checks a host must pass); `open_or_create_host`;
  `PrincipalStore::open_host`, `change_committing`, `reload_from_host`, `host_full_batch` and
  `host_seal_key`; `create_password_shared_committing` and `change_password_shared_committing`.
- **Lockout:** `create_lockout_file` and `check_lockout_file`; `PrincipalStore::locked_now` and
  `lockouts`; `AuditState.lockout` (`LockoutMark::Crossed` or `Locked`).
- **Client case folding:** `PrincipalStore::set_client_case_fold` and `client_case_twins`;
  `PrincipalRead::fetch_client`, a provided method that is exact unless the store folds.
- `GssContext::wrap_size_limit` in `krb5-gss`; `etype_list_der` in `krb5-protocol`;
  `anonymous_client` in `krb5-client`.
- The `krb5-s2k` crate: AES `string_to_key` and `string_to_key_iter` with no clock, RNG or
  std, for wasm32. `string_to_key` takes params as MIT's
  `krb5_c_string_to_key_with_params` does: `None` is the default count, and an empty
  block is refused, so pass `None` for an absent or empty `s2kparams`.
- The `krb5-kadmin` binary (installed as `kadmin`), `krb5_admin::kadmin_main` and
  `krb5_config::expand_hostname_conf`.

`krb5_kdc::Error` gains variants (`Host`, `Record`, `HostRecordsWithoutStash`,
`StashWithoutHostRealm`, `LockoutMissing`, `LockoutUnreadable`, `LockoutForeign`), and
`AuditState` the `lockout` field, and `krb5_types::pac::PacError` gains `Range`. All three are
now `#[non_exhaustive]`, so a later one doesn't break a build: a `match` on `Error` or
`PacError` needs a `_` arm, and an `AuditState` is made with `AuditState::default()` and then
its fields are set.

## One store and its locking

`shared_dump` returns a `SharedDump` (`Arc<RwLock<PrincipalStore>>`). Cloning it
into a `SharedStore` (`Arc<RwLock<dyn Store>>`) — `let kdc: SharedStore = dump.clone()`
— is that same lock, so the KDC loop and kadmind serve one store: a write on
either is what the next AS, TGS, or admin read sees, with no file round trip.

Every store mutator refuses outside `PrincipalStore::change()` before it touches
anything. KLLDAP's seam writes (`remove_in`, `set_status`) run inside `change()`;
`put_policy` / `delete_policy` commit themselves. On a shared store, a password
change or a create goes through `change_password_shared` or `create_password_shared`,
which derive the keys under no lock and then take the write guard for the `change()`.
They derive under the guard instead when a policy is bound and `kadmin/history` has no
key yet, or when another write changed the principal between the derive and the guard;
the password-quality checks run under the read guard. Measured in the lab on a 4-vCPU
VM with the writers in the KDC's process: paced to MIT's own write rate, `kinit`'s p99
was 38 ms, where MIT's KDC under its `kadmin` writers gave 95 ms; unpaced, at about 52
writes a second (twice that rate), it was 849 ms (p50 236 ms). Pace or batch a bulk sync.
`set_password`, `create_principal_3_in`, `change_password_staged` and `AdminSession`
derive while the caller holds the guard, so every KDC read waits on the string-to-key;
use them only on a store nothing else is reading. `set_status` on a missing principal
is `NotFound`, and the caller decides what that means. A kadm5 hook or a plugin
must not take the store's write guard or re-enter the store: a hook runs after the
write and the database file's lock, but still under the caller's write guard and
before kadmind replies. A create's postcommit hook runs even on a failed change, as
MIT's does.

With `persist_paths`, `change()` writes the database file before it returns, so a
write kadmind acknowledges is on disk, as with MIT's db2. A host that keeps the realm
in its own database uses host mode, below.

## Host mode

A host implements `host::KerberosStore` (`load`, `commit_change` of a `HostChange`, and
`prepare`) and opens the realm with `open_or_create_host`. The stash and the lockout file come from
`HostPaths`; kdc.conf's `database_name` and `key_stash_file` are not used.

- **First boot** (no rows in the host, no stash): the realm is created, the stash
  written and the lockout file created, then every row is committed. If that commit
  fails, the stash stays, marked by `<stash>.bootstrap`: the next start retries with that key
  if the host is still empty, or opens if the commit landed. **A later boot**
  requires the lockout file, loads the rows and opens each record's seal with the
  stash's key; principals the bootstrap adds are committed.
- **A migrated realm:** `load_dump_with_stash_path` (or `load_dump_with_stash` with the stash's
  bytes), commit `host_full_change()` to the empty host,
  `create_lockout_file` (before or after the commit), then `open_or_create_host`, with
  that stash at `HostPaths.stash`.
- **`create_lockout_file`** is an exclusive create at 0600 that never truncates. An
  empty file is valid, with counts from zero; an unreadable or foreign one is refused.
- **Boot errors.** `HostRecordsWithoutStash`, rows but no stash: restore the stash
  that sealed them. `StashWithoutHostRealm`, a stash but an empty host: restore the
  host's database, or import the dump again beside the stash. `BootstrapMarkerWithoutStash`,
  a first start's marker with its stash gone: restore the stash; only for a realm that never
  started, remove the marker so the next start bootstraps. `LockoutMissing`,
  `LockoutUnreadable`, `LockoutForeign`, a later boot whose file is missing, unreadable
  or another file's: restore it, or let `create_lockout_file` make an empty one.
  `Host(..)` is `load`'s or `commit_change`'s own error. `Record(..)` is a row that won't
  open: the wrong key, a swapped name or a tampered body.
- **Changes:** `change()` commits each change's rows, policies included, before it
  returns; a refused or failed commit leaves the store as it was, and kadmind reports
  `Refused`, `Failed`, `NotReady` as `KRB5_KDB_CONSTRAINT_VIOLATION`,
  `KRB5_KDB_ACCESS_ERROR`, `KRB5_KDB_DBNOTINITED`. A host may also answer
  `KerberosStoreError::Denied { kadm5_code, text }`: the image is restored with no
  reload and the client gets that code. `commit_change` gets a `HostChange`: the
  `WriteIntent` (operation, caller, names, client mask, key/salt list, password), one
  `RowChange` per touched row with a kadm5 mask and the mark, what `prepare` returned,
  and the batch.
  `change_as` declares an intent; a write that declares none arrives as `Unspecified`.
  kadmind and kpasswd call `prepare` for every declared write, outside every lock.
  `change_committing` and the two `_committing` password helpers replace the commit with
  the caller's closure, which gets the same `HostChange` as `Embedded` and is always
  called; they commit the host's own rows in one transaction. A change that touched no
  row does not otherwise reach the host. The host marks the principals it owns with
  `set_host_owned_in` (TL type 0x004B) and may install a `HostAdmission` module with
  `PluginSet::set_host_admission` for their logins and ticket requests. In host mode
  the first password change under a history policy keeps `kadmin/history` in the same
  change, so a refused change leaves none.
- **Fail fast:** the commit runs under the store's write guard, so KDC lookups wait on
  it: `commit_change` and `load` must return within seconds when the database is unreachable,
  with `Failed` or `NotReady`. Lockout counters stay in the side file, never the host
  (power cuts: `security.md`'s lockout row).
- **After `Failed` or `NotReady`** the store reloads from the host by itself, at once,
  or at the start of the next change while the host is down. Call `reload_from_host`
  only when the host's rows change outside the store (a restore, the host's own import)
  and lookups must see them before the next write.
- **Audit:** `AuditState.lockout` is set on AS requests only: `Crossed` on the failure
  that reaches the limit, `Locked` on a refusal while locked.
- Run `host::conformance::run` in the host's tests, or `run_own` when your own changes (the
  bootstrap, `change_committing`'s closure) take another path than `commit_change`.

## Bootstrap

`bootstrap_realm_into` fills a store the caller owns. It creates only the
K/M, krbtgt, `kadmin/admin`, `kadmin/changepw`, and optional admin rows that
are missing, and does not rotate a key that is already there. An existing realm
stamps each new row with the active K/M kvno (`TL_ACTKVNO`, else the newest key).
A new realm uses `RealmSpec.mkvno`; `kdb5_util create` and `embed-realm` use 1.
`Bootstrapped.kvno` is that kvno. The admin requires pre-auth unless `AdminSpec`
says otherwise. The admin keytab comes back on `Bootstrapped` on every open, with the
current key, for the caller to write.

After bootstrap, keep no master key: drop `Bootstrapped.master`, and don't read the
stash, parse a dump, or use `PrincipalStore::persist_paths` yourself; the store does
all three. Back the stash and the database up together. `Bootstrapped`, `MasterKey`,
`Principal`, `OpaqueKey` and `KeySlot` are `#[non_exhaustive]`, so a later field or variant
doesn't break a build: build a `Principal` with `PrincipalBuilder`.
`Principal::key_slots()` returns every key slot as a `KeySlot`: `Usable(&KeyEntry)`, or
`Opaque(&OpaqueKey)` for an enctype this build can't use, which is kept wrapped and
written back, as MIT keeps it. `Principal::keys_in_order()` returns the usable keys
alone. Both are in MIT's fetch order: kvno descending, stable.

`create_database` writes the stash (a temp file renamed into place, mode 0600),
then both lock files, then the database by renaming a finished temp file into
place. That rename is the commit. A re-run that finds the stash and no database
reuses that master and kvno. A database with no lock file is refused, as an open is.

`open_or_create(paths, profile, admin) -> Result<(PrincipalStore, Bootstrapped),
Error>` does that whole open-or-create — a present database is opened, a stash with no
database resumes its master and kvno, else a new random master — then
`bootstrap_realm_into` and `create_database`. An embedder gets the crash-safe
resume without copying the example's lines; `examples/embed-realm` calls it. In host
mode, `open_or_create_host` takes the place of `open_or_create` and `create_database`,
and a stash with no realm is refused rather than resumed (above).

## Config by `ProfileSet`

`ProfileSet::from_structs(realm, krb5, kdc)` builds the realm's configuration from
the `Krb5Conf` and an optional `KdcConf` (`kdc: Option<KdcConf>`). `store.apply_profile(&profile)` then gives
the store the realm's ticket lifetimes, flags, and enctypes. Apply it before
serving (the example applies it before `--create-trust` and `--allow-to-delegate`).
For PKINIT, call `store.init_pkinit(&profile)` after `apply_profile`, as the
daemon does; it returns the failure to log, if any. The example calls it.

## kadmind and kpasswd

`Kadmind::new` prepares the store (`prepare_store`, which calls `apply_profile`),
checks the acceptor names, and takes the kpasswd key when the service set asks
for it. `Listeners::bind` binds the sockets, and `Kadmind::serve` runs the loop
on the caller's thread until a `Shutdown`. The binary's log is `KlogAdmin`; an
embedder passes `TracingAdmin` or its own `AdminLog`. Password-quality modules
and kadm5 hooks on `KadmindConfig` apply to that kadmind alone, the modules after
the built-ins, as MIT loads its modules beside them; empty lists keep
`register_pwqual` and `register_kadm5_hook`. Remote MIT `kadmin` on 749 is that
loop on a thread beside the KDC's, or `krb5-kadmind` run beside the embedder.

`krb5_admin::ServeLimits` caps what one kadmind loop takes on. `max_connections`
(45) and `max_request` (1 MiB) are MIT's defaults. `idle_timeout` and
`per_ip_conns` are `None` by default, as MIT keeps neither; set them to shed an
idle RPC connection or to refuse a new one past a per-source-IP count. A record
that stalls is always closed at the loop's 35 s per-record deadline, whatever
these are set to. `Kadmind::with_unauth_idle_timeout` sheds only connections not
yet signed in (New in 1.3.1).

## kadm5 hooks and `kadm5_auth`

`kadm5_hook` ([`Kadm5Hook`](../../crates/krb5-kdc/src/store/kadm5_hook.rs)) lets an
embedder register a module with `register_kadm5_hook`; it runs after the write,
still under the caller's write guard and before kadmind replies. The directory need
not register one.

`kadm5_auth` is the admin-authorization interface: an embedder's `Kadm5Auth` module
goes in `KadmindConfig.auth_modules` or is chosen by `[plugins] kadm5_auth`, and the
built-in `acl` and `self` modules answer each verb alongside it. A module returns
`Decision::Allow`, `Abstain` or `Deny`; `Deny` refuses at once, and the
allowing module supplies the restrictions (`docs/parity/a4-kadmin.md`). A target
whose name isn't UTF-8 is decided by the built-in `acl` and `self` modules
alone, by its bytes; other modules aren't asked. kadmind may ask a module under the
store's read or write guard, since it looks the target up first, as MIT resolves
aliases first: a module must not call back into the store, and should return quickly.

## OTP and require-MFA

The `otp` kdcpreauth module (RFC 6560) asks an embedder `OtpVerifier`; a second
verifier of a taken name is an error. `OtpVerifyRequest` names the FAST armor ticket's
client (`armor_client`, `armor_realm`), so a verifier can require the user's own armor.
MIT does not refuse a password login for a principal that keeps a key, so MFA is
enforced one of three ways, each with the indicator the principal's `otp` attribute
or the type's `[otp]` indicator names, and none on krbtgt (which would refuse the
keytab login that gets the FAST armor):

- **(a)** `require_auth = <indicator>` on each service to protect — MIT-native and
  per-service, but the client still gets a TGT and only the protected service refuses;
- **(b)** an embedder `KdcPolicy` (e.g. `examples/embed-realm`'s `require_mfa`)
  refusing the AS and the TGS of a flagged client whose ticket lacks the indicator
  (denial code 24, which neither reveals the password oracle nor skips the lockout
  count) — KDC-wide and strongest, but custom;
- **(c)** a keyless principal — no long-term key, so no password to fall back to,
  simplest but with no password path at all.

`OtpVerifier::verify` runs on four shared `otp-verify` threads with a queue of 64.
The KDC answers at the request's deadline and fails closed, but a verifier still
running keeps its thread, so `verify` should return by `req.deadline` itself (for
example, by setting its socket timeouts from it). `verify` runs on a plain thread
with no async runtime: an async verifier brings its own (a runtime `Handle`) and
builds its futures, timers included, inside that runtime's `block_on`. The four
workers bound OTP logins at about four per check-duration (a 1 s check allows
about 4 a second), and once 64 are queued, a login fails with preauth failed
(`OTP verifier queue full`).

## Logging and plugin sets

The serve functions take `&KdcLog` as the last argument. `KdcLog::process` uses
the process log; `KdcLog::with_sink` installs an `Arc<dyn klog::LogSink>` for that
serve loop; `klog::set_sink` sets the process sink. `LogSink::line` receives the
severity and the message. The MIT-format per-request line comes from a klog sink;
a subscriber with no sink and no `klog::init` gets the structured `kdc.issue`
event, and startup and the other klog lines still reach tracing on `krb5_klog`. A
`TracingAdmin` embed gets one `admin` event per kadm5 operation and per password
change; the MIT-format line for that operation goes to a klog logger.

A store keeps its own kdcpreauth, kdcpolicy, audit, authdata, and OTP modules.
Register on the store, or before it is opened. A global register after a store
has opened applies only to stores opened later, and the KDC logs that at error.
The same module again is a no-op; a different module of that name is added.
`[plugins] kdcpolicy` and `[plugins] audit` select modules by name; the audit
name `json` loads only when `enable_only` lists it.

## The `rasn` `[patch]` and `panic = "unwind"`

The build pins a vendored `rasn`: `rasn = "=0.28.14"` with `[patch.crates-io]
rasn = { path = "vendor/rasn" }`. The patch makes the BER decoder fail a message
whose OPTIONAL explicit field or SEQUENCE OF element is present but does not
decode, and decode as MIT 1.22.2 does (`vendor/rasn/PATCHES.md` has the diff). An
embedder's workspace must carry the same patch, from this repository at the tag its
`krb5-*` crates come from:

```toml
[patch.crates-io]
rasn = { git = "https://github.com/Aelieth/kerber-rust", tag = "v1.3.1" }
```

Without it, `krb5-types` fails to compile on `rasn::KERBER_RUST_NEEDS_THIS_PATCH`.

Keep `panic = "unwind"` (the default). The serve loop and the plugin and OTP
paths `catch_unwind` each request and each plugin call, turning a panic into a
dropped connection or an error instead of a crashed KDC; `panic = "abort"`
defeats that.

## Privileged ports by pre-bound sockets

The embed-safe serve calls take sockets the caller already bound:

- `serve_until(store, udp, tcp, shutdown, limits, log)`
- `serve_all_until(store, Vec<UdpSocket>, Vec<TcpListener>, shutdown, ListenLimits, log)`
- `serve_all_with(store, Vec<UdpSocket>, Vec<TcpListener>, &Shutdown, KdcServeOptions, log)`

So bind the privileged ports first — `bind_udp_listeners(addrs)` and
`bind_tcp_listeners(addrs)` (or `bind_tcp_listeners_with_backlog`), which may run
while the process still has the privilege to bind below 1024 — then serve on them.
`serve` and `serve_all` instead install SIGTERM / SIGINT handlers, and `serve_daemon` takes
the caller's. All three are behind the `daemon` feature, so they are not the embed path.

`Shutdown::new()` with `Shutdown::stop_flag()` is the `AtomicBool` that
`serve_all_until` polls; `serve_all_with` wakes on its pipe. Give the KDC loop and
`Kadmind::serve` each their own `Shutdown` and trigger both: loops sharing one can drain each
other's wake. `ListenLimits` holds `max_tcp_workers`, `max_tcp_request`,
`max_dgram_reply_size`, and `shutdown_poll` (250 ms by default; it must be more
than zero). The KDC's TCP backlog is 128.

## Process hardening

A default build does not change process credentials: the in-process privilege
drop is a `test-hooks` facility for the lab, which runs the KDC as root in a
container. An embedder that binds privileged ports drops privileges by its own
means — systemd `User=` or ambient capabilities, or a drop after the bind — and
applies the usual daemon hardening, such as disabling core dumps so key material
never reaches one.

## Threading

The KDC loop and `Kadmind::serve` run on the thread that calls them; the crates
are synchronous and start no runtime of their own. A tokio embedder runs each on
a thread of its own and calls `block_on` only from such a loop thread, never from
a runtime worker, which it would block. No store or plugin re-entry: a plugin or a
kadm5 hook must not take the store's write guard or call back into the store. A
host's `commit_change`, `prepare` and `load` run on the thread that calls the open, `change()` or
`Kadmind::serve`, so a tokio host makes those calls off a runtime worker too.
