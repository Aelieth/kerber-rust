# Structured logging schema

Library crates emit [`tracing`](https://docs.rs/tracing) events. They
never install a subscriber. The programs do, where `[logging] json`
asks for the stream (below), and tests install their own.
`krb5-embed-realm` always installs a stock fmt subscriber at info
(`krb5_kdc=info,krb5_admin=info`), on standard output; its test-hooks
build takes `RUST_LOG` instead when it's set.

## Where the stream goes

The daemons write the JSON stream only where `[logging] json` names a
destination: `STDOUT`, `STDERR` or `FILE:path` (appended to, created
0640, opened once at the start and not reopened on SIGHUP). It is read
from the profile of the daemon log below, kdc.conf first: `krb5kdc`
and `kadmind` with their `[logging]` destinations, `kpropd` from the
same KDC profile (`kprop`, as MIT's, reads none). Without it there is no stream.
MIT's daemons print none, and in the foreground (`krb5kdc -n`,
`kadmind -nofork`) ours print what MIT prints: `krb5kdc: starting...`
or `kadmind: starting...` on standard error. `STDOUT` and `STDERR`
apply in the foreground only, since a detached daemon has neither;
`FILE:` applies in both. The three read the one path, and under Fedora
43's targeted SELinux policy only the daemon whose log type the file
carries can open it: a new file in `/var/log` takes its creator's type
(`krb5kdc_log_t`, `kadmind_log_t`), and the others may only append
(`allow daemon logfile:file { append getattr ioctl lock }`, no `open`).
For the KDC's stream, create `/var/log/krb5kdc.log.json` first and
`restorecon` it; kadmind then runs without its stream, and each start
of kadmind logs one AVC denial for that open.
MIT does not read the relation, so a kdc.conf
shared with MIT may carry it (settled live beside MIT 1.22.2's
`krb5kdc` and `kadmind`). Each program filters the stream with its own
filter: `warn,krb5_kdc=info,krb5_admin=info` for `krb5kdc`, `kadmind` and
`kpropd`. Library events from crypto, ASN.1 and protocol, and the KDC's
own bookkeeping, are `debug`. A failed decode or decrypt is `debug` too, since a peer can cause one;
a stored key that won't decrypt is an `error` from the KDC. Other library warnings and errors show.
One `info` record remains per AS or TGS
request and per kadm5 or kpasswd operation, in each output. The daemon
log and a klog sink get the MIT-format line. The KDC's JSON stream and
an embed subscriber get one `kdc.issue`, with `duration_us` on a success
and on a Kerberos error. kadmind's JSON stream gets one `admin` record
per kadm5 operation and per password change. A hard server error stays
at `error`. `klog::set_sink` sends the MIT-format lines to the
embedder. The per-request line and the per-operation admin line are
not also sent to tracing. With no sink and no `klog::init`, the other
klog lines are `tracing` events on target `krb5_klog`. A `KdcLog`
passed to the serve loop is that KDC's sink. Only a `test-hooks`
build (the gates') takes `RUST_LOG` instead; a release build reads
no `RUST_LOG`, as MIT's programs read none. The daemons write the
stream from the one loop that serves every client, so a destination
that blocks, a pipe its reader stops draining (`STDOUT` into a pipe,
or a `FILE:` that is a FIFO), holds every client until it takes the line.

The gates read the stream from the daemons' standard output:
`json_log_on` (`scripts/lib/gate-common.sh`) puts `json = STDOUT` in
the stock kdc.conf and krb5.conf of each container they start before
any copy of them is kept. A profile a gate
writes for our KDC alone, whose log it reads for a status word,
carries the relation itself: a daemon whose kdc.conf and krb5.conf are
both the gate's own reads neither stock file.

## Fields

| Field | Required | Meaning |
| --- | --- | --- |
| `event` | yes | Stable name. From Rust: a `krb5_log::events` constant (`crypto.encrypt`, `asn1.decode`, `kdc.issue`, `admin`, …; every constant there is emitted somewhere). From the harness containers: `harness.start`, `harness.kdc.ready`, `harness.kinit`, `samba.start` (see below) |
| `correlation_id` | yes | 32 hex chars; one ID per *exchange* (crypto/ASN.1 inherit the parent via `enter_correlation`; they do not mint a new ID per op). The harness containers echo the `CORRELATION_ID` they were started with (`none` when unset) |
| `component` | yes | Rust: `krb5-crypto`, `krb5-asn1`, `krb5-protocol`, `krb5-kdc`, `krb5-admin`, or `krb5-client`. Harness: `harness` (the MIT KDC container), `samba-harness` |
| `outcome` | yes | `ok`, `error`, or `krb-error`; the KDC's dispatch adds `retransmit` and `discard`, and the `admin` event `done` and `unauthorized` |
| `duration_us` | crypto/asn1 | Wall time of the operation |
| `etype` | crypto | IANA encryption-type number |
| `key_usage` | crypto | RFC 3961 usage, when applicable |
| `pdu` | asn1 | Rust type name of the PDU |
| `byte_len` | asn1 | Encoded or input length |
| `error` | on failure | `Display` of the error (no key material) |
| `code` | krb-error | RFC 4120 error-code on `kdc.issue` |
| `e_text` | krb-error | MIT `log_tgs_req` status string (`PROCESS_TGS`, `GET_LOCAL_TGT`, `FIND_FAST`, …) |
| `detail` | krb-error | MIT `k5_setmsg` text when MIT has one; otherwise Rust's own. Omitted when empty. Not on the wire. |
| `kind` | kdc.issue | `AS_REQ` or `TGS_REQ` (`kdc_log.c`) |
| `req_etypes` | kdc.issue | MIT `ktypes2str`: `N etypes {name(num), …}` |
| `from` | kdc.issue | Client address (`k5_print_addr`) |
| `status` | kdc.issue | `ISSUE` on success; MIT status word on fail |
| `authtime` | kdc.issue | Ticket `authtime` as a Unix timestamp |
| `etypes` | kdc.issue | MIT `rep_etypes2str`: `etypes {rep=name(num), tkt=…, ses=…}` |
| `client` | kdc.issue | Unparsed client (`user@REALM`) |
| `server` | kdc.issue | Unparsed server (`krbtgt/REALM@REALM`) |
| `s4u` / `s4u_client` | kdc.issue | `PROTOCOL-TRANSITION` or `CONSTRAINED-DELEGATION` |
| `record` | kdc.audit | One JSON object using MIT `j_dict.h` keys |
| `module` | kdc.authdata.module | Name of the kdcauthdata module that returned the error |
| `path` / `uid` / `gid` | protocol.secret_file | The file saved, and the owner and group of the file it replaced |

Canonical Rust `event` strings live in `krb5_log::events`; the field
names above are written literally at each `tracing` call site (there
are no `FIELD_*` constants). `client.tgs`, `client.pkinit`,
`client.fast`, `kdc.lookaside.full`, `kdc.pkinit`,
`kdc.authdata.module`, and `protocol.secret_file` are constants there
too, so no library call site writes an `event` string literal.

`target` is the Rust module path (`tracing`'s default). It is not part
of the log contract. Gates and tests match `event` and the fields in
the table. Moving a function into another module may change `target`
and must leave `event` unchanged.

## Harness log lines

The two container entrypoints under `harness/` are shell, not
`tracing`; each writes its lines with `printf` to stdout (`docker
logs`), one JSON object per line with the same `event` /
`correlation_id` / `component` / `outcome` core plus `realm`. Their
names are declared here and nowhere in Rust:

| `component` | `event` | Extra fields | Emitted |
| --- | --- | --- | --- |
| `harness` | `harness.start` | `kdc_port` | `harness/entrypoint.sh`, before the KDB is created |
| `harness` | `harness.kdc.ready` | `kdc_port`; `error` on `outcome=error` | once `krb5kdc` listens on 88, or after the wait times out |
| `harness` | `harness.kinit` | `principal` | after the in-container `kinit`; `outcome` `ok` or `error` |
| `samba-harness` | `samba.start` | — | `harness/samba/entrypoint.sh`, before `exec samba` (the domain is provisioned in the image) |

Gate scripts depend on one of these by exact string:
`scripts/lib/gate-common.sh`, `scripts/run-harness.sh` and
scripts/kadmin-mit-gate.sh waits for
`"event":"harness.kinit"` with `"outcome":"ok"` (and fails on
`"outcome":"error"`). Renaming an event renames those greps.

A request that reaches `handle_request` and gets a reply logs one
`event=kdc.issue` line at `debug`, including `duration_us`:
`outcome=ok` for an AS-REP or TGS-REP, and for a **KRB-ERROR** PDU
`outcome=krb-error` plus `code` (RFC 4120 error-code) and `e_text`
(MIT `log_tgs_req` status word, e.g. `BAD_TRANSIT`, `FIND_FAST`).
FAST unwrap failures also log `detail` when non-empty (MIT's
`k5_setmsg` message where MIT has one; Rust's own otherwise). The
critical-FAST-option `detail` (`FAST option`) is Rust's text — MIT
has no `k5_setmsg` for `UNKNOWN_CRITICAL_FAST_OPTION`.
Code 25 logs `e_text=NEEDED_PREAUTH`. A handler error (an issued reply
that cannot be encoded) logs `outcome=error` at **error** instead. An
empty reply (MIT DISCARD) logs nothing from `handle_request`.

When the request decodes as an AS-REQ or TGS-REQ, a second `kdc.issue`
line, at `info`, carries MIT's tuple. On success it is the ISSUE tuple: `kind`,
`req_etypes`, `from`, `status=ISSUE`, `authtime`, `etypes`
(`rep_etypes2str`), `client`, and `server`; TGS S4U adds `s4u` and
`s4u_client` to the same line. After a KRB-ERROR it is the fail tuple, with
the status word and `outcome=krb-error`. Unexpected transit-path errors
are `tracing` **error** (`kdc_log.c:201-206` `LOG_ERR`).

The KDC's dispatch logs its own `kdc.issue` lines: a reply resent
from the lookaside cache at `debug` with `outcome=retransmit`, and a
duplicate that arrives while the first copy is being processed at
`debug` with `outcome=discard`. A request that panics is answered with
nothing and logged `event=kdc.transport` at **error**.

A kdcauthdata module that returns an error logs
`event=kdc.authdata.module` at **error** with `correlation_id`,
`component`, `outcome=error`, `module`, and `error`, and the KDC runs
the next module (`kdc_authdata.c` `handle_authdata`). It is not a
`kdc.issue` line, so a request still logs only the `kdc.issue` lines
above.

A database, stash or keytab save whose writer may not give
the new file the replaced file's owner or group (an unprivileged
writer) logs `event=protocol.secret_file` at **warn** with
`correlation_id`, `component`, `outcome=ok`, `path`, the old `uid` and
`gid`, `detail` (`owner not kept`, `group not kept`, or `owner and
group not kept`), and `error`; the save completes. With SELinux
permissive, a new file whose SELinux context cannot be set logs the same
event with `detail` `SELinux context not set` and is created without it
(enforcing, the save fails). The daemons' filters keep every crate but
`krb5_kdc` and `krb5_admin` at `warn`, so the line shows.

A KDC that cannot record a client's lockout attributes in
`principal.lockout` (the file is missing and the database is not open
read-write to it, is no lockout file, or cannot be opened read-write or
written) logs `event=kdc.issue` at **warn**, once for each of the two
causes (no file it may open; one it may not write), with
`correlation_id`, `component`, `outcome=error` and the reason, ending
`lockout counting is off`, as `detail`, and writes the same text to its
daemon log. Lockout counting stays off until the file can be written. A
KDC that can open the database read-write makes a missing file itself.

A realm MIT's `kdb5_util` made has no `principal.lockout`. The KS oracle
realm is one of these, so the first counted login logs that warning
until the file is created beside the database, as an upgrade does, or
the KDC runs where it may make the file.

The `KdcAudit` registry (`kdc_audit.c`) writes `event=kdc.audit`
when `[plugins] audit` `enable_only` names `json`, with MIT
`j_dict.h` field names (`event_name`, `event_success`,
`stage`, `tkt_out_id`, `req_id`, `fromport`, `fromaddr`, …).
`tkt_out_id` is SHA-256 of `ticket.enc_part.ciphertext` as 64
uppercase hex digits. `req_id` is 31 alphanumeric characters
(MIT `REQID_LEN` including NUL). In a `test-hooks` build only,
`KRB5_KDC_AUDIT=test` appends the same JSON to `KRB5_KDC_AUDIT_LOG` (default `au.log`).
Each store keeps its own audit modules. A new store copies the
process default, and a module registered on one store is not on
another.

## The daemon log (`[logging]`)

Besides the JSON stream, `krb5-kdc` and
`krb5-kadmind` write MIT's text log (`krb5_log::klog`, MIT
`lib/kadm5/logger.c`). The destinations are the `[logging]` relations
of the daemon's profile, kdc.conf first, then krb5.conf with its
includes: every `kdc` (KDC) or `admin_server` (kadmind) value, else
every `default` value, else syslog with facility AUTH. Fedora's
`/etc/krb5.conf` routes them to `/var/log/krb5kdc.log` and
`/var/log/kadmind.log` this way. `krb5-kadmin-local` opens the
`admin_server` destinations the same way, as MIT's `kadmin.local`
does, and writes only the dictionary notice to them.

| Destination | Meaning |
| --- | --- |
| `FILE:path` | append; a new file is created 0640 |
| `FILE=path` | write from the start without truncating, as MIT does |
| `STDERR` | standard error |
| `CONSOLE`, `DEVICE=path` | `/dev/console` or the path, lines ending CR LF |
| `SYSLOG[:severity[:facility]]` | `/dev/log`; the severity is ignored, the facility defaults to AUTH |

A spec that does not open is reported on standard error as MIT reports
it (`Couldn't open log file …`, `… cannot parse <…>`). Each line is
`Mmm dd hh:mm:ss host prog[pid](Severity): message`; debug lines go to
syslog only unless `[logging] debug = true`. SIGHUP reopens the files,
so logrotate's `systemctl reload` moves the daemon to a new one.

What is logged is what MIT logs: `setting up network...`, `set up N
sockets` and MIT's bind-failure lines; `commencing operation` /
`shutting down` (KDC) and `starting` / `finished, exiting` (kadmind);
at kadmind's and kadmin.local's start, `No dictionary file specified,
continuing without one.` without a `dict_file`, or `WARNING!  Cannot
find dictionary file …, continuing without one.` for a missing one;
one `AS_REQ` / `TGS_REQ` line per answered request (`ISSUE` with the
reply etypes, or the status word and the error's message) with the
`... PROTOCOL-TRANSITION` / `... CONSTRAINED-DELEGATION` line after an
S4U request; before the `AS_REQ` line of a request a preauth module
refused, `preauth (NAME) verify failure: MESSAGE` for that module
(`encrypted_timestamp`, `encrypted_challenge`, `spake`, `pkinit`, `otp`),
SPAKE's first round with `More preauthentication data is required`;
the transited-path lines; MIT's net-server lines: `closing
down fd N` when a TCP or kadm5 connection ends, `too many connections`
and `dropping TCP fd N from ADDR` (`RPC` for kadm5) past the cap of 45
connections, `TCP client ADDR wants N bytes, cap is M`, the two
`DISPATCH: repeated (retransmitted?) request …` lines, `TEXT - while
dispatching (udp)` / `(tcp)` for a request the KDC or kpasswd refuses or
discards, `Got signal to reset` / `Got signal to request exit` at debug,
and after kadmind's `finished, exiting` a `closing down fd N` for each
connection and socket left; and per kadm5 request one `Request:` or `Unauthorized
request:` line with client, service and address, plus the `chpw` /
`setpw` lines of kpasswd; for a kadm5 call the RPC layer refuses, MIT's
`Miscellaneous RPC error: ADDR, …`, `WARNING! Forged/garbled request: …`,
`Authentication attempt failed: ADDR, RPC authentication flavor N`,
`Invalid KADM5 procedure number: ADDR, N`, and for a context that does
not establish `Authentication attempt failed: ADDR, GSS-API error
strings are:` with the major status's text, then this side's error
where MIT's names the mechanism's minor status. The `fd N` in the net-server lines can be
higher than MIT's for the same socket: the signals' wake pipe holds five
descriptors where MIT's loop holds one eventfd.

Each daemon writes its lines from the one loop that serves every client,
as MIT's does, so a destination that blocks (a pipe nobody reads, a
stalled syslog) holds every client until it takes the line.


As MIT's, kadmind prints only its one `fail_to_start` line on stderr when kadm5.acl does not load; the reason and the
syntax line go to the `admin_server` log. With no such log (the syslog default, and no syslogd in a container), set
`admin_server = STDERR` or `FILE:` to see them.

## `KRB5_TRACE`

The client tools write MIT's trace log, a stream apart from the JSON
one, to the file `KRB5_TRACE` names: `kinit`, `klist`, `kvno`,
`kdestroy`, `kswitch`, `kpasswd` and `ktutil`, in a release build too,
as MIT's do. The file is opened once the tool has read its profile,
appended to, and created 0600, so `klist` and `ktutil`, which trace
nothing, still create it, as MIT's do. `KRB5_TRACE=/dev/stderr` puts
the lines on standard error; nothing else goes there or to standard
output. A program the kernel marks secure (setuid, setgid or file
capabilities) ignores the variable, as MIT's `secure_getenv` does.
`kadmind` does not read `KRB5_TRACE`, and `krb5kdc` reads it only for PKINIT's
lines, where MIT's read it through `krb5_init_context`. `kprop` traces as MIT's does (its AS
exchange, the authenticator it sends and the AP-REP `kpropd` answers
with), opening the file at start-up. `krb5-iprop-pull` traces its client
half (the AS and TGS requests for the iprop service) and opens the file
at its first line.

Each line is `[pid] seconds.microseconds: message`. The messages are
MIT 1.22.2's (`include/k5-trace.h` and SPAKE's `trace.h`), written
where our exchanges do what MIT's do: the request to the KDCs and each
send and answer, the AS exchange and its preauth (encrypted timestamp,
encrypted challenge, SPAKE, FAST, and PKINIT's generic lines), the TGS requests with their
referrals and S4U, the cache and keytab lookups and stores, and the
kpasswd exchange. Where our flow differs from MIT's, the lines show
ours: under FAST, when the KDC offers SPAKE, MIT's `kinit` tries SPAKE
before the encrypted challenge and ours sends the challenge. PKINIT's lines
(`pkinit_trace.h`) are traced by `kinit` and the KDC.

A key prints as its enctype and the first two bytes of its SHA-1
(`aes256-sha2/4149`), as MIT prints it. No line carries key, password
or seed bytes: the SPAKE algorithm result, which MIT prints whole,
prints as the same four-digit hash (`docs/mit-deviations.md`). The
encrypted timestamp's plaintext and ciphertext print as hex, as MIT's
do, where both travel on the wire in the clear. Inside FAST armor,
which hides them, the ciphertext is under the long-term key and prints
as the same four-digit hash, so the trace gives no offline password
check that the wire does not (`docs/mit-deviations.md`).

## Logs as metrics

Every issue and crypto/ASN.1 event already carries `duration_us` and
`outcome`. An aggregator (log shipper, `analyze-kdc-slo.py`)
derives counts, rates, and p99 from those fields.
**In-process counters, a metrics crate and Prometheus are not provided.**
Do not add them unless the project later opts in.

## Example (JSON subscriber)

```json
{"event":"crypto.encrypt","correlation_id":"9f2c…","component":"krb5-crypto","etype":19,"key_usage":2,"duration_us":412,"outcome":"ok"}
```
