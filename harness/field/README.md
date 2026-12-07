# `harness/field/`: the KVM field lab (section F0)

Section F proves kerber-rust against real systems: Fedora clients (SSSD,
gssproxy, NFS, sshd, Firefox), Keycloak, Windows/AD and KLLDAP. Every scenario
runs first against a stock Fedora MIT `krb5-server` realm (the oracle), then
against kerber-rust. This directory builds the lab those scenarios run in:
the Fedora VMs on this host, plus `deb13` (Debian 13), `ub26` (Ubuntu 26.04)
and `rocky10` (Rocky Linux 10), on a private NAT network with its own DNS.

`lab.sh` is a harness. It drives libvirt, cloud-init and Anaconda, and it
asserts nothing about Kerberos. The VMs carry no Kerberos server software and
no realm. The field scenarios install those: by hand first (the hand records
`f-<scenario>`), then repeatably through `run.sh`
([Field runs](#field-runs-runsh)). The one VM that is meant to carry a
Kerberos build is `mitd3` ([below](#mitd3-upstream-mit-with-des3)).

## Address plan

Network `kerber-lab`: NAT on `$FIELD_LAB_NET.0/24`, bridge `virbr-kerber`.
Gateway, DHCP and DNS are on `$FIELD_LAB_NET.1` (libvirt's dnsmasq).

| Name | Address | libvirt domain | OS | vCPU / RAM / disk | Role |
| --- | --- | --- | --- | --- | --- |
| `kdc.kerber.test` | `.10` + a LAN NIC | `kerber-kdc` | Fedora 43 Cloud | 2 / 2 GiB / 20 GB | MIT `krb5-server` (oracle), then kerber-rust |
| `services.kerber.test` | `.11` | `kerber-services` | Fedora 43 Cloud | 4 / 6 GiB / 40 GB | rootful podman: Ganesha NFS, Keycloak, lldap |
| `kdc2.kerber.test` | `.12` | `kerber-kdc2` | Fedora 44 Cloud | 2 / 2 GiB / 20 GB | replica. Defined by hand (L22). `up` does not start it; `up kdc2` does. `rebuild kdc2` is refused. A bare `reset kdc2` uses `f44-base` |
| `deb13r.kerber.test` | `.36` | `kerber-deb13r` | Debian 13 | 2 / 3 GiB / 30 GB | DS's same-family replica, as kdc2. Defined by hand: a `virt-clone` of `kerber-deb13` at `mit-server-deb13` (MAC `52:54:00:4b:52:24`), with a DHCP host and DNS record made by `net-update … --config --live`. A clone keeps the source's cloud-init network file, pinned to the source's MAC, and its machine-id and ssh host keys, so before its snapshot it gets its own: with `deb13` off, one boot on `deb13`'s MAC (`virsh detach-interface`/`attach-interface --config`), where `/etc/netplan/50-cloud-init.yaml`'s MAC is rewritten to its own, `/etc/machine-id` is made anew (`systemd-machine-id-setup`) and `ssh-keygen -A` makes new host keys; then its own MAC back, one boot showing its lease at `.36` and ssh, and the snapshot `mit-server-deb13`. `harness/hand/ds-baselines.sh <sha> deb13 rep` makes `mit-replica-deb13` and `rust-replica-deb13` |
| `rocky10r.kerber.test` | `.37` | `kerber-rocky10r` | Rocky 10 | 2 / 3 GiB / 20 GB | the same for Rocky 10 (MAC `52:54:00:4b:52:25`, from `mit-server-rocky10`; the pinned MAC is `mac-address=`, in upper case, in `/etc/NetworkManager/system-connections/cloud-init-lab.nmconnection`) |
| (none in the table) | `.35` | `kerber-win` | Windows 11 | 8 GiB | defined by hand (plan-WIN; MAC `52:54:00:4b:52:23`); `lab.sh` does not know it, so read `virsh net-dumpxml kerber-lab` for the addresses in use, not this table |
| `client1.kerber.test` | `.21` | `kerber-client1` | Fedora Kinoite 43 | 4 / 6 GiB / 40 GB | the fleet's client type (the reference client kit's twin), SPICE desktop |
| `client2.kerber.test` | `.22` | `kerber-client2` | Fedora 43 Cloud | 2 / 3 GiB / 20 GB | sshd target, second NFS client, headless checks |
| `klldap.kerber.test` | `.30` | `kerber-klldap` | Fedora 43 Cloud | 2 / 3 GiB / 30 GB | rootful Docker (`moby-engine`): KLLDAP with its own KDC (F3) |
| `mitd3.kerber.test` | `.31` | `kerber-mitd3` | Fedora 43 Cloud | 4 / 4 GiB / 20 GB | upstream MIT krb5 1.22.2 built from the release tarball: the des3 oracle (B22) |
| `ub26.kerber.test` | `.32` | `kerber-ub26` | Ubuntu 26.04 Cloud | 4 / 8 GiB / 60 GB | CI mirror. `lab.sh up` does not start it; `lab.sh up ub26` does. Parked unless that run is under way |
| `deb13.kerber.test` | `.33` | `kerber-deb13` | Debian 13 | 2 / 3 GiB / 30 GB | lagging peer (krb5 1.21.3). Started with the field VMs. Not built from the Fedora image |
| `rocky10.kerber.test` | `.34` | `kerber-rocky10` | Rocky Linux 10 | 2 / 3 GiB / 20 GB | release passes and on demand. `lab.sh up` does not start it; `lab.sh up rocky10` does |

Field runs use Fedora 44 snapshots (`f44-base` and the ones the scenario table names), whatever the
table's image was built from.

- **DHCP:** static leases by MAC (`network-kerber-lab.xml.in`, the table in
  `lab.sh`). Other machines get `.100`–`.199`.
- **DNS:** forward and reverse records for every name above. `kerber.test` is
  local only, so unknown names get NXDOMAIN and nothing leaks upstream.
  Everything else is forwarded upstream.
- **AD:** `ad.kerber.test` is forwarded to the AD test DC (`FIELD_AD_DC`), so the
  VMs resolve the DC's name (F2-AD). The realm is `KERBER.TEST`.
- **Own name:** a VM's own name resolves locally (systemd-resolved /
  nss-myhostname), not through DNS. In `getaddrinfo` order the answer is the
  IPv6 link-local address, then the lab address, and on kdc then the LAN
  address (on klldap, Docker's default bridge gateway). This is stock Fedora. A client
  running on kdc itself tries `fe80::…%2` first.

### kdc's LAN NIC (macvtap)

`kdc` has a second NIC: macvtap in bridge mode on the host's wired NIC (the
lowest-metric wired default route; override with `KERBER_LAB_LAN_IF`). It
takes a DHCP address from the user's real LAN. Its only job is to let the AD
DC reach the KDC, and RA3's SPNEGO target, which runs on kdc.

`/usr/local/sbin/kerber-lab-lan-nic` confines the NIC. The kdc user-data's
`bootcmd` writes the script and runs it once. That stage runs before sshd
starts, so nothing listens on the LAN unfiltered.

- **Inbound filter:** nftables table `inet kerber_lab_lan`, on that NIC only.
  - It accepts established/related traffic, DHCP replies (`udp sport 67 dport
    68`, so the lease renews), and the DC's address to tcp/udp 88 and tcp 80.
  - It drops everything else from the LAN, including 22, 464, 749 and ICMP.
  - The lab NIC and loopback are not filtered.
  - `kerber-lab-lan-filter.service` loads `/etc/nftables/kerber-lab-lan.nft`
    before `network-pre.target` on every boot, including after a `reset`.
- **Routes and DNS:** the NIC carries no default route, no DHCP routes, no
  DNS and no IPv6 (`never-default`, `ignore-auto-routes`, `ignore-auto-dns`,
  `ipv6.method disabled`). Traffic to the LAN's range leaves through it
  on-link. Everything else, internet included, goes through the lab NAT.
- **Check it:**
  - `lab.sh check kdc` asserts the table and its unit.
  - `lab.sh ssh kdc sudo nft list table inet kerber_lab_lan` shows the rules
    with their counters.
  - To open the NIC for a moment: `sudo nft delete table inet kerber_lab_lan`.
    `sudo systemctl restart kerber-lab-lan-filter` closes it again.
  - A firewall added to kdc later must leave this table in place.
- **Verified from the DC** with WinRM `Test-NetConnection` (2026-10-01).

- **Host to kdc:** by design, macvtap does not carry traffic between the host
  and its own guest. Reach kdc from the host at `$FIELD_LAB_NET.10`.
- **LAN address:** `lab.sh ip kdc lan` reads it from the guest agent.
- **Lab subnet:** the other VMs are not reachable from the LAN. kdc is the only
  VM exposed to it, which is why RA3's SPNEGO target runs on kdc (tcp 80).

## Usage

Run on the host or inside the `rust-dev` distrobox. In the distrobox, `lab.sh`
sends host commands through `distrobox-host-exec`, with the working directory
set to the directory that contains `lab.sh`. The caller's cwd is not used.
That directory has to be a path the host can see (this checkout is). A copy
whose path exists only inside the container still cannot see the VMs. The
script needs membership in the `libvirt` group and no sudo.

`up`, `down`, `destroy`, `rebuild`, `reset` and `snapshot` take
`~/kerber-lab/state/lab.lock` with `flock -w 60`. When that lock is held, the
command exits 1 and says the lab is held. `status`, `ssh`, `ip`, `check` and
`collect` do not take it. `run.sh` holds the same file on fd 9 for the whole
field run; a `lab.sh reset` that run starts keeps the hold instead of waiting
on it.

```sh
harness/field/lab.sh up                 # build or start the field VMs; not ub26, rocky10, or kdc2
harness/field/lab.sh status             # VMs, addresses, snapshots, kdc's LAN address
harness/field/lab.sh check              # ssh, DNS + reverse, time sync, internet; kdc LAN + filter + AD DC :88; client1 SDDM
harness/field/lab.sh check --lab-only kdc   # the same without what reaches past the lab: internet, LAN address, AD DC
harness/field/lab.sh ssh kdc            # shell as 'lab' (passwordless sudo)
harness/field/lab.sh ssh client2 -- sudo dnf -y install krb5-workstation
harness/field/lab.sh ip kdc             # $FIELD_LAB_NET.10   (ip kdc lan: the LAN address)
harness/field/lab.sh snapshot kdc mit-oracle   # offline snapshot (shut down, snapshot, start)
harness/field/lab.sh reset all          # kdc, services, client1, client2, klldap to 'f44-base'; mitd3 stays on 'mit-d3'; deb13 stays on 'base'; kdc2 is not selected
harness/field/lab.sh reset all base     # name base to take those VMs, and mitd3, to 'base' too
harness/field/lab.sh reset kdc mit-oracle
harness/field/lab.sh collect kdc ~/kerber-lab/runs/hand-r1 /var/log/krb5kdc.log /etc/krb5.conf
harness/field/lab.sh down               # shut the VMs down (the network stays up)
harness/field/lab.sh rebuild kdc --yes  # one VM from scratch (after a template change). kdc2 is refused
harness/field/lab.sh takeover deb13     # DS: deb13 answers as kdc.kerber.test (live record; kdc must be shut off)
harness/field/lab.sh release            # kdc.kerber.test back on kdc; `check` fails while a move is left over
harness/field/lab.sh destroy --yes      # remove the VMs, volumes, pool and network
```

- **`up`:** builds each missing Fedora or Ubuntu VM, waits for provisioning
  and takes snapshot `base`. `up` and `up all` leave `ub26`, `rocky10`, and
  `kdc2` shut off; name one to start it. `up kdc2` starts the existing domain
  and does not take a snapshot named `base`. `deb13`, `rocky10`, and `kdc2`
  are not built from an image in this script. A missing domain is an error.
  - Timing: about 20 minutes from nothing with the images already downloaded
    (measured 2026-10-01). Most of it is the Kinoite install and upgrade and
    the cloud VMs' package upgrade. Downloading the 4.5 GB of Fedora media
    first took 6 minutes more.
  - `reset all` brings every selected VM back and boots it. kdc, services,
    client1, client2 and klldap revert to `f44-base`. `mitd3` stays on
    `mit-d3` (the snapshot with the MIT build). `deb13` stays on `base`.
    `kdc2` is not selected. `reset kdc2` with no snapshot name reverts to
    `f44-base` and boots. `reset all base` names `base`, so those VMs and
    `mitd3` go there too. About 30 seconds.
  - Interruptions: a VM without `base` is finished from whatever state it is
    in. An install that ended is never booted again.
  - Later runs only start stopped VMs.
- **`collect <vm> <dir> [file...]`:** writes `<dir>/<vm>/journal.txt` (the last
  `COLLECT_MINUTES`, default 60), `collect.txt`, and the listed files under
  `<dir>/<vm>/files/`.
- **Snapshots:** taken offline (internal qcow2), so a revert is a cold boot.
  chrony then steps the clock at start. A memory snapshot would resume with a
  stale clock, and Kerberos needs synced time.
- **`destroy`:** touches only lab objects: the `kerber-*` domains, every volume
  in pool `kerber-lab`, the pool and the network. It keeps the downloaded
  images, the SSH key and the console password.

## Field runs: `run.sh`

`run.sh` makes the hand-run field records repeatable. It drives the real
products on the lab (the doc's own blocks on kdc, the installed daemons, MIT's
clients on client2) and keeps their logs, one line per check. It is a harness,
not a gate: no ci-policy judge, ledger row or CI job runs it.

```sh
make field PROFILE=nightly REF=main               # every scenario of the profile
make field PROFILE=nightly REF=main ONLY=upgrade  # one of them
harness/field/run.sh --profile nightly --ref main --only upgrade   # the same, without make
harness/field/run.sh ad-trust --ref main --leg both   # the real AD DC: upgrade, then ad-trust
harness/field/run.sh --profile weekly --ref main --only upgrade,kpasswd --leg both   # 464's cells, on demand
harness/field/run.sh --profile weekly --ref main --only upgrade,kdc-profile --leg both   # kdc.conf's cells, on demand
harness/field/run.sh --profile weekly --ref main --only upgrade,kdb-writes --leg both   # the store's write cells, on demand
harness/field/run.sh --profile weekly --ref main --only upgrade,pkinit --leg both   # PKINIT's cells (the L6 certificates), on demand
harness/field/run.sh --profile weekly --ref main --only upgrade,replica --leg both   # the replica cells (lab.sh up kdc2 first), on demand
harness/field/run.sh --profile weekly --ref main --only upgrade,rollback --leg both   # "Going back to MIT", on demand (leaves kdc on MIT)
harness/field/run.sh --profile kill-loop --ref main   # the kill loop (lab.sh up kdc2 first), on demand: upgrade, then kill-loop
harness/field/run.sh --profile load --ref main --leg both   # 600 s of load per leg (FIELD_LOADGEN: the ref's loadgen)
harness/field/run.sh --profile load-long --ref main --leg both   # the burn-in's load: 3600 s per leg
harness/field/run.sh --profile lt --ref main --leg both   # restart, kdc-hostile, otp-default, rd-safe (lab.sh up kdc2 first; FIELD_RDSWEEP)
harness/field/run.sh --grade-logs ~/kerber-lab/runs/<run>   # the log grader over a finished run
(. harness/field/ds/deb13.env && . harness/field/ds/deb13r.env && harness/field/run.sh --profile ds --ref main --leg both)   # DS on Debian 13 (rocky10*.env: Rocky 10): deb13 and deb13r up, kdc and kdc2 shut off
(. harness/field/ds/deb13.env && harness/field/run.sh --profile kill-loop --ref main)   # DS's kill loop there
```

- **Options:**
  - `--profile nightly|weekly|kill-loop|load|load-long|lt|ds` picks the scenarios, in the order of the table
    under [Scenarios](#scenarios);
  - `--only a,b` runs some of them;
  - `--leg mit|rust|both` picks the realm (default `rust`). `both` runs one
    leg at a time, MIT's first (the oracle): every selected scenario on the
    MIT baseline, then every one on the ref under test. Each scenario of a leg
    uses the kdc that leg's `upgrade` left, so a leg without `upgrade` runs
    against whatever kdc holds, and its `kdc.leg` check fails when that is not
    the leg's KDC.
- **`run.sh ad-trust`** is the only way to run `ad-trust`, which changes the AD
  DC and undoes it (`--profile ad-trust` is refused); it is in no profile, so a
  DC outage or a DC clock past 240 s never reddens the nightly.
- **The tree under test** is `git archive <ref>` of this repository, read-only
  (`GIT_OPTIONAL_LOCKS=0`; `FIELD_REPO` in `field.env` names another). A dirty
  checkout runs the harness, never the product.
- **Preflight:**
  - it takes `~/kerber-lab/state/lab.lock` (flock). When that is held, the run
    exits 1 before it makes a run directory; it only makes `~/kerber-lab/runs`
    and the lock file when they are missing.
  - every snapshot `baseline.env` names must exist;
  - no `lab.sh takeover` state file is left (`pre.takeover.left`, every run): a
    run killed past its postflight leaves a role's name on a distro VM, which a
    Fedora run would then test;
  - with `FIELD_ROLE_KDC=<vm>` in the environment (DS; never `field.env`), the
    `kdc` role is that VM: `lab.sh` sends `kdc` there, its snapshots are checked
    there, and `pre.takeover` moves `kdc.kerber.test` to it. Postflight's
    `post.release` moves it back, also on an early exit;
  - `FIELD_KDC_FAMILY` (`rpm`, `rocky` or `deb`; `lib/family.sh`) names that VM's
    paths, units, packages and docs headings. `rpm` and `rocky` read the daemons'
    `/var/log` files; `deb` reads the journal (Debian's units keep `/var/log`
    read-only), rendered as MIT's FILE lines by `lib/journal-lines.py`, so the
    log rows read the same. `ds/<vm>.env` sets both, and the three snapshots
    `harness/hand/ds-baselines.sh` makes;
  - with `FIELD_ROLE_KDC2=<vm>` too (DS's `ds/<vm>r.env`), the `kdc2` role is that
    same-family replica, as `kdc`'s is: `lab.sh` maps `kdc2`, its snapshots are
    checked there, and `pre.takeover.kdc2` moves `kdc2.kerber.test` to it until
    `post.release.kdc2`. The postflight fails if either takeover file is left.
    `replica` stops at setup when kdc moved without kdc2;
  - `lab.sh check --lab-only` of the VMs the selected scenarios use: ssh, DNS
    and reverse DNS, time sync, kdc's LAN filter. It never fetches from the
    internet, needs no LAN address and never probes the AD DC, so an outage
    there does not fail a run.
  - the sha256 of `/etc/krb5.conf`, and in the `rust-dev` distrobox also of the
    host's own, `/run/host/etc/krb5.conf`.
- **Postflight**, after a stop or an error too:
  - those sha256s unchanged;
  - nothing new in the host's `/tmp` owned by the user;
  - `lib/scan-secrets.py` over the whole run, its planted control first.
  - Every run leaves `/tmp/claude-<uid>` and `/tmp/grok-file-lock-<uid>` out
    of that check and counts both on the `post.host.tmp` line. Those trees are
    CLI scratch for this user, written whether or not that CLI is driving the
    run; either may be absent (after a reboot), and the line says so. The
    browser's top-level Chromium names (`.org.chromium.Chromium.*`,
    `org.chromium.Chromium.*`, `scoped_dir*`) and GIMP's (`gimp-*`) are left out too, and counted
    and listed on that line. Any other new path still fails the guard.
  - The guard is `lib/tmp-guard.sh`. Other users' directories this user cannot
    search are skipped. A name that vanishes mid-scan is not an error; any other
    scan error fails the guard (`new in /tmp: unknown`). `lib/tmp-guard-check.sh
    SCRATCH` checks it on scratch roots, plus one read-only pass over `/tmp`.
- **Limits:** a scenario has `FIELD_SCENARIO_TIMEOUT` seconds (default 1800),
  and each of its commands `FIELD_CMD_TIMEOUT` (default 900), cut to what is
  left of the scenario's time. A command over its limit is stopped and fails
  its check, so a hung command cannot hold the lab lock.
- **A stop** (SIGINT, SIGTERM or SIGHUP) ends the running scenario once its
  current command returns; the scenario's cleanup runs and the rest are NOT-RUN.
- **The result:**
  - any failed check or guard fails the run; a check that ran again counts once, by its last line;
  - a scenario or leg that could not run is NOT-RUN, which is never a pass;
  - the exit status is 0 only when every selected scenario passed;
  - when `upgrade` fails, the scenarios after it in that leg are NOT-RUN (kdc
    does not run that leg's KDC).
- **Records:** `~/kerber-lab/runs/<UTC>-<sha12>-<profile>/` holds:
  - `summary.txt` and `run.log`;
  - `guards/`: the preflight and postflight checks, the krb5.conf sums and the
    `/tmp` list;
  - one `<scenario>/<leg>/` per leg:
    - `record.txt`: every command, its output through `lib/redact.py`, its exit
      status;
    - `checks.tsv`: one line per check (name, PASS / FAIL / INFO, expectation,
      exit status, what was seen, its line in `record.txt`);
    - `result`, `collect/` (journald and the non-secret files) and `pcap/` (a
      capture without the AS exchanges);
    - `logs/`: what kdc's `krb5kdc.log` and `kadmind.log` gained during the scenario
      (`offsets` holds `lib/log-since.sh`'s marks; a log logrotate renamed is read from the
      rotated file, then the new one; a reset kdc's log is copied whole), its Kerberos
      units' journal since it began (`units.txt`) and `window`, saved by `run.sh`
      after each leg.
  - `log-grade/`: on a weekly with both legs, the postflight's `post.log.grade`
    runs `lib/log-grade.py` over the `logs/` (MIT's leg first): no panic in any
    line, each `kdc.issue` JSON event with a `correlation_id` where ours' leg
    configures `[logging] json` (the record keeps the relation as `logs/json.conf`
    and a file stream as `logs/krb5kdc.log.json`; the profiles run the README's
    config, which has none, so it is INFO "not configured"), and each
    `(Error)` line of ours matched, as a class, by MIT's in the same scenario or
    by `lib/log-grade.allow`.
  - `runs/index.tsv` has one line per run. The last 30 runs and every failed one
    are kept.
  - The run's `TMPDIR` is its own `tmp/`, with the ref's archive and any raw
    capture copied from a VM. It is removed when the run ends, after a stop or
    an error too (not after a SIGKILL). A raw capture on a VM is deleted as soon
    as it is copied, and by the scenario's cleanup.
- **Secrets** come from `~/kerber-lab/secrets` (`baseline.env` names the files)
  and reach a VM only on ssh stdin.
- **Inputs not in git** go in `~/kerber-lab/field.env` (0600, the shape of
  `field.env.example`).
- **A hand runner** takes the same lock, so no field run starts under it:
  `flock -n ~/kerber-lab/state/lab.lock bash` (held while that shell runs).
- **Never:** a snapshot created or deleted, a git ref written, the AD DC touched,
  but for `ad-trust`'s changes #1-#4 and #7 (`lib/ad.sh`), each undone in the
  same run (a standing OK, 2026-10-16).

`lib/`, shared by `run.sh` and the scenarios:

| File | What |
| --- | --- |
| `rec.sh` | The recorder: `run` / `runin` (a VM command, stdin for secrets), `host` / `hostin`, `limited` (any other command, under the same time limit), `once` / `twice` / `chpw` (secrets for stdin), `check` / `checklast` (graded lines of `checks.tsv`), `observe` / `observelast` (INFO lines), `kdcmark` / `kdcsince` (kdc's daemon logs; the mark is a check, and no line is read without one), `capstart` / `capstop` (captures), `waitsync`, `finish` |
| `redact.py` | The record filter: every value under `~/kerber-lab/secrets` and in `~/adlab/env`, trace key prefixes, `encrypted <hex>`, the encrypted-timestamp and SPAKE trace values, OIDC codes, SPNEGO tokens, cookies, PEM keys |
| `compare.py` | Grades a scenario's two legs by check: `DIVERGED`, `REGRESSION`, `ORACLE-FAIL`, `KNOWN` or `NOT-RUN`. A plain string compare of each check's text. |
| `al1-start-probe.sh` | `kadmind-start`'s cells: one start of kadmind against a profile that injects a failure. |
| `client-opens.sh`, `profile-opens.sh` | `kdc-profile`'s cells: how often each program opens each profile file. |
| `embed-otp-guest.py`, `embed-otp-stub.py` | `embed-otp`'s driver on the kdc VM, and the RADIUS stub for its MIT leg. |
| `scan-secrets.py` | Every one of those values in every file of a run, in UTF-8 and UTF-16-LE (keytab keys raw and as hex); a planted control first; a hit fails the run |
| `tmp-guard.sh`, `tmp-guard-check.sh` | `run.sh`'s `post.host.tmp` guard (`tmp_guard MARK OUT [ROOT]`), and its check on scratch roots plus one read-only pass over `/tmp` (`tmp-guard-check.sh SCRATCH [SECS]`: the trees absent, a stray file, an unreadable directory, no mark, the real `/tmp`, churn). |
| `journal-lines.py` | `journalctl -o json` records as MIT's FILE log lines (`Mon DD HH:MM:SS host prog[pid](severity): message`, MIT's severity names; `logger.c:58-66`, `:584-616`, `:661-672`), for `LOGSRC=journal` (Debian's family) |
| `log-since.sh` | A log's mark (lines, bytes, inode, the head's sha256) and its text since the mark, through logrotate's rename; a mark no file holds fails the read. `rec.sh`'s `kdcmark`/`kdcsince`, `run.sh`'s log collector and the scenarios' own log marks send it to the VM on stdin |
| `log-grade.py` | The log grader over a finished run's `logs/` (`run.sh --grade-logs`, a weekly's postflight): no panic in any line, no unread line holding an error, each `kdc.issue` correlated (counted per scenario), each `(Error)` line of ours in MIT's same scenario as a class, or in `log-grade.allow` (`prog`, ERE, reason, tab-separated; none yet); MIT's leg first |
| `pcap-keep.sh` | A capture's copy without any AS exchange (IP fragments of other messages kept), checked to hold no AS message |
| `strings-check.sh` | R1's strings check of the test-only names on a VM, by file or by install manifest (every program it lists, none skipped); `--control` must go red |
| `install-check.sh` | On a VM after `make install`: every program the install manifest lists is byte-identical to the checkout's build (`cmp`, the names paired by its `dist/install.sh`) |
| `l6-certs.sh` | `pkinit`'s L6 certificates, made on kdc as root: a P-256 CA and KDC identity, an RSA 2048 CA and KDC identity, a CA the KDC does not trust, and alice's five identities, staged in `<dir>/client2` for the scenario to pipe to client2; a set that verifies is kept, else all of it is made anew |
| `docblocks.py` | A doc section's shell blocks, by heading, run one top-level command at a time in one session, each with its exit status (a here-document stays whole, and so does a command a trailing `\`, `&&`, `\|\|` or `\|` carries on to the next line, or a quote left open at the end of a line carries on to the line that closes it) |
| `ktrace.sh` | An MIT client command with its `KRB5_TRACE`, and an `answers:` line naming the transports the replies came over |
| `leg.sh` | A scenario's leg from `baseline.env`'s `MIT_*` or `RUST_*` set: `legset` (secret file names), `resetvm`, `kdcis` (kdc runs the leg's KDC: MIT's packaged binaries, or the install manifest and the ref's build), `servicesready`, `ktcheck` (a keytab against the KDC's keys), `tgtline` / `tktcheck` (a ticket's life, renewable span and flags from `klist -f`), `countlast` |
| `acl-variant.sh` | The `svc/setup` ACL-settle helper (promoted from the L2 hand record): `acl_variant <letters> <tag>` writes `kadm5.acl` giving `svc/setup` those letters on `host/*` and `nfs/*`, restarts kadmind, then grades the `addprinc` and `ktadd` from client2 against the outcome the letters dictate (MIT's refusal texts); both legs run it |
| `kt-vs-kdc.py` | A keytab's newest kvno and enctypes (`klist -k -e`) against the KDC's `getprinc` |
| `kt-records.py` | `client-tools`' keytab helper on client2: a v2 keytab with an unknown enctype, and two keytabs compared record by record with the timestamps zeroed (it never prints a key) |
| `kdc-hostile.py` | `kdc-hostile`'s sender on client2 (python3 on stdin): one hostile input per cell at the KDC's port 88, the same bytes on both legs, and one outcome line (`reply krb-error N`, `silence`, `close`, then for TCP whether the stream stayed open) |
| `kdc-req-proxy.py` | A UDP/TCP proxy in front of a KDC on client2 for `client-tools` and `ad-trust`: it writes each request's shape (padata types and order, options, enctypes, sname) as a JSON line and compares two runs flow by flow (`--compare`). It never prints a key |
| `kdc-rewrite-proxy.py` | A UDP/TCP man-in-the-middle in front of a KDC: it rewrites replies (`as-rep-cname`, `strip-fx-fast`; `scripts/mit-fast-kdc-gate.sh`), or answers a named realm's AS-REQ itself with a client referral (`refer`; `client-tools`' CR cells). It logs each request's realm and each reply's error code, never a key |
| `rpc-probe.py` | One ONC RPC call over TCP and its answer on one line (the accept_stat or auth_stat, or none): procedure 0 under AUTH_NONE by default; `--proc`, `--flavor`, `--cred` and `--verf-len` shape the call, and `--then` makes a second one on the same connection (`kdc-profile`, `kdb-writes` KR) |
| `nfs-probe.sh`, `spnego-probe.sh`, `check_spnego.lab.sh` | S2's probes, run in throwaway containers on services (image `localhost/s2-nfs-probe:f43`, own network namespace): the kit's NFS client set-up and alice's, root's and bob's NFS access; the kit's `check_spnego` (its helper block and function verbatim from kit commit `e9f3325`, only the four SSO constants set to the lab's) and the two requests by hand |
| `kc-events.sh` | Keycloak's events since a time, read-only through the admin API from the host (the admin password on stdin, the token through a pipe) |
| `lldap-membership.sh` | S1's: one lldap group membership added or removed on services (lldap's admin password on stdin) |
| `ad.sh`, `ad/*.ps1`, `dc-ps.py` | `ad-trust`'s DC: each PowerShell script run over WinRM (`dc-ps.py`, the AD secrets from `FIELD_ADLAB_ENV`) and shown whole in the record; the DC's state against `ad/baseline.txt` before and after; every change logged before it is made and undone by `ad/undo.ps1`, which touches only those changes |
| `ptydrive.py` | R2's pty driver: `su`, `passwd` and `pamtester` on a pseudo-terminal, their prompts answered from stdin |
| `cc-remove.py` | `client-tools`' ccache helper on client2: MIT's `krb5_cc_remove_cred` (ctypes on client2's libkrb5) on one credential of a cache, by its server, and a `--self-test` on made-up credentials. It never reads a key |
| `setpw.py`, `udp-send.py` | `kpasswd`'s drivers on client2: one set-password request through MIT's libkrb5 (ctypes; `krb5_set_password_using_ccache`, or with `--frame` the request built from `krb5_mk_req_extended` and `krb5_mk_priv` so the password may hold a NUL), and kpasswd's own error frame sent back to it, or a junk AP-REQ |
| `kill-loop.py` | `kill-loop`'s driver, run as root: `drive` on kdc (the ops, the kills, a dump after each kill, `expect.jsonl` of what the acknowledged ops left) and `judge` on kdc2 (each dump through MIT's `kdb5_util load`, then MIT's `listprincs` and `getprinc`) |

## Scenarios

| Scenario | Profiles | Legs | VMs: baseline snapshot (MIT / rust) | Reference hand records (MIT; rust) | Duration (MIT / rust) |
| --- | --- | --- | --- | --- | --- |
| `upgrade` | nightly, weekly; `ds` on DS's distro VM | mit, rust | kdc: `f4-mit-f44` / `rust-field-p12-f44` (reset; the rust leg leaves it on the ref's install); client2: `rust-ssh-f44` (rust leg, reset) | f-UP1 | under 1 / about 3.5 min (the build about 2) |
| `kadmind-start` | nightly, weekly; `ds` on DS's distro VM | mit, rust | kdc as `upgrade` left it (the running kadmind holds 464/749, which cell A1c needs) | f-AL1-start | under 1 / under 1 min |
| `secrets-gcore` | weekly, after `kadmind-start` (kdc as `upgrade` left it, before any scenario restarts kadmind or changes the realm's keys); on demand with `--only upgrade,secrets-gcore` | mit, rust | kdc as `upgrade` left it (gdb installed when missing; `sruser` deleted at the end); client2: `mit-kit-fc44` / `rust-ssh-f44` (reset) | none: SR-1's first record | about 1 / 1 min |
| `services` | nightly, weekly | mit, rust | services: `f4-mit-f44` / `services-rust-f44` (reset); kdc as `upgrade` left it | f-S2-services; f-S2-rust | about 2 / 2 min |
| `nfs-client` | nightly, weekly | mit, rust | client2: `mit-kit-fc44` / `rust-ssh-f44`, services: `f4-mit-f44` / `services-rust-f44` (both reset); kdc as `upgrade` left it | f-R4-mit + f-R5-mit; f-R4 + f-R5 (client2's legs) | about 1.5 / 1.5 min |
| `sssd-login` | nightly, weekly | mit, rust | client1: `mit-sudo-fc44` / `rust-nfs-sso-f44`, services: `f4-mit-f44` / `services-rust-f44` (both reset); kdc as `upgrade` left it | f-R2-mit; f-R2 (headless) | about 2 / 2 min |
| `ad-trust` | none: `run.sh ad-trust` | mit, rust | client2: `mit-kit-fc44` / `rust-ssh-f44` (reset); kdc as `upgrade` left it; the AD DC (WinRM; its changes undone in the run) | f-RA-mit; f-RA, f-FULL-r2 `hand/ra` | about 2 / 2 min (the hand legs: 117 / 112 s) |
| `klldap-swap` | nightly, weekly | mit, rust | klldap (not reset; the leg cleans its own artifacts) | f-F3-mit (mit leg), f-F3 (rust leg) | about 4 min (mit) and 8 min (rust) with BuildKit's cache warm; much longer cold (see below) |
| `kdc-profile` | weekly; on demand with `--only upgrade,kdc-profile` for a change to how kdc.conf is read; `ds` on DS's distro VM | mit, rust | client2: `mit-kit-fc44` / `rust-ssh-f44` (reset); kdc as `upgrade` left it, its kdc.conf restored after each cell | none: the CF cells' first record | about 6 / 6 min |
| `kdb-writes` | weekly; on demand with `--only upgrade,kdb-writes` for a change to how the store writes; `ds` on DS's distro VM | mit, rust | client2: `mit-kit-fc44` / `rust-ssh-f44` (reset); kdc as `upgrade` left it, its scratch principals and policies removed at the end | none: the SW cells' first record | about 1 / 1 min |
| `ticket-flags` | weekly, after `kdb-writes` and before `client-tools`; on demand with `--only upgrade,ticket-flags` | mit, rust | client2: `mit-kit-fc44` / `rust-ssh-f44` (reset); kdc as `upgrade` left it; scratch principals and policies removed; `kadmin/changepw`'s PWCHANGE flag restored | none: the TF cells' first record | about 2 / 2 min |
| `client-tools` | weekly, after `ticket-flags` and before `pkinit`; on demand with `--only upgrade,client-tools` | mit, rust | client2: `mit-kit-fc44` / `rust-ssh-f44` (reset); kdc as `upgrade` left it; in the rust leg kdc's build of our client programs is piped to client2's `~/ct/bin`; scratch principals removed | none: the CT cells' first record | about 1 / 2 min |
| `pkinit` | weekly; on demand with `--only upgrade,pkinit` for a change to PKINIT; `ds` on DS's distro VM | mit, rust | client2: `$PK_SNAPSHOT_CLIENT2` when set (reset), else as it stands; kdc as `upgrade` left it, the L6 certificates made on it for the run (`lib/l6-certs.sh`) and client2's piped there, its kdc.conf restored after | none: the PK cells' first record | about 2 / 2 min |
| `kpasswd` | weekly, last but `replica` and `install` (on a leg that allows it, it changes krbtgt's and kadmin/changepw's keys); on demand with `--only upgrade,kpasswd` for a change to kpasswd or chpass; `ds` on DS's distro VM | mit, rust | client2: `mit-kit-fc44` / `rust-ssh-f44` (reset); kdc as `upgrade` left it | none: the KH cells' first record | about 2 / 2 min |
| `rollback` | weekly, last but `replica` and `install` (it leaves kdc on MIT, and `replica` resets it); on demand with `--only upgrade,rollback` | mit, rust | kdc as `upgrade` left it, on MIT afterwards; client2: `mit-kit-fc44` / `rust-ssh-f44` as the run left it | none: docs/install.md "Going back to MIT" | under 1 / under 1 min |
| `replica` | weekly, last but `install`: kdc is reset to the MIT primary; on demand with `--only upgrade,replica`, and `FIELD_REPLICA_BAKED=1 --only replica --leg rust` for the parent's baked programs; `ds` on DS's distro VM | mit, rust | kdc: `f4-mit-f44` in both legs (reset); kdc2: `f4-mit-f44` / `rust-replica-f44` (up for the preflight, reset at the start and the end, then parked); client2: `mit-kit-fc44` (reset) | none: the REP cells' first record | about 6 / 7 min |
| `embed-otp` | none, and in no profile, so `run.sh` cannot select it: it runs by hand, once its binaries are placed (its header) | rust (MIT 1.22.2 first, as the oracle) | kdc: `$MIT_SNAPSHOT_KDC` (reset) | none | not timed |
| `install` | weekly, last: it resets kdc to its pristine `f44-base` snapshot and builds a realm from scratch; `ds` on DS's distro VM | mit, rust | kdc: `f44-base` in both legs (reset to the pre-realm snapshot; the rust leg installs the ref from `docs/install.md`, the MIT leg Fedora's `krb5-server`); client2: `mit-kit-fc44` / `rust-ssh-f44` (reset) | f-L2-mit-realm; f-L2-rust (R1 install, L2 realm) | about 1 / 4 min |
| `kill-loop` | none: `run.sh --profile kill-loop` (upgrade, then kill-loop), the 1.2 cut's crash proof; on DS's distro VM with `ds/<vm>.env` | rust (MIT is the judge) | kdc as `upgrade` left it, its kl principals and stale `.principal.tmp-*` removed at the end; kdc2: `f4-mit-f44` in the rust leg (up for the preflight, reset at the start and the end, then parked) | none: its first record | about 5 min |
| `load` | `load` (600 s per leg) and `load-long` (3600 s, the burn-in's) | mit, rust | kdc as `upgrade` left it, its lt principals removed at the end; client2: as the leg's snapshot (reset) | none: the LD cells' first record | about 12 / 12 min (`load`), 62 / 62 (`load-long`) |
| `restart` | `lt` | mit, rust | kdc as `upgrade` left it, its daemons SIGKILLed and started again, the rw principal removed at the end; kdc2: `f4-mit-f44` (reset at the start and the end, then parked); client2: reset | none: its first record | about 4 / 4 min |
| `kdc-hostile` | `lt` | mit, rust | kdc as `upgrade` left it; client2: reset | none: its first record | about 3 / 3 min |
| `otp-default` | `lt` | mit, rust | kdc as `upgrade` left it, otpdef and otparm removed at the end; client2: reset | none: its first record | about 2 / 2 min |
| `rd-safe` | `lt` | mit, rust (no KDC is asked: the same cases on both) | client2: reset | none: its first record | about 1 / 1 min |

With `--leg both`, the six nightly scenarios take about 20 minutes, and the weekly 16 about 70 (2026-11-03, every VM reset by the run).

**The MIT baselines** are the Fedora 44 disks a leg resets to. kdc `f4-mit-f44`
is the MIT realm and boots serving. client1 `mit-sudo-fc44` is the kit-joined
client, NFS and SSO. client2 `mit-kit-fc44` is the kit-joined client with MIT's
krb5-workstation. services `f4-mit-f44` has Ganesha and Keycloak keyed from the
MIT realm. Every scenario's `kdc.leg` check makes sure its leg ran against the
right KDC.

`scenarios/upgrade.sh --leg mit` is minimal: kdc back to `f4-mit-f44`, Fedora's
`krb5-server` binaries as packaged, `krb5kdc` and `kadmin` active, the same
`listen.sockets` check as the rust leg, and a `listen.backlog` check that expects
MIT's port 88 at 5 (the rust leg expects 128). The package versions are recorded.

`scenarios/upgrade.sh --leg rust` puts the ref under test on kdc, so it runs first:

- It resets kdc and client2 to their baselines and waits for chrony. Then it
  records the realm as the baseline serves it (`listprincs`, `getprinc alice`).
- It copies the ref's archive to kdc as `~/kerber-rust-<sha12>`; the archive
  stands in for the doc's `git pull`.
- It runs docs/install.md as written. The blocks come from the archive's own
  copy, by heading, so a doc change is what runs:
  - Build's block, without `git clone` and `cd kerber-rust`;
  - "Upgrading kerber-rust" block 1, with `REALM` set to the realm, `PREFIX=/usr`
    and `OLD` empty;
  - the listen-entry edit the doc asks for, when its listing prints an all-IPv6
    entry;
  - block 2.
  - Every command must exit 0. The listing may exit 1, when there is no entry.
- Then it checks, as the hand record did:
  - kdc runs the ref's build: each program the install manifest lists is
    byte-identical to `target/release/<its build name>` (`lib/install-check.sh`),
    and `sha256sum -c` of the manifest passes;
  - `ss` shows exactly `0.0.0.0` and `[::]` on 88 udp/tcp, 464 udp/tcp and 749
    tcp, with listen queues 128 / 5 / 2 (port 88, kpasswd, RPC);
  - MIT's `set up 4 sockets` / `set up 6 sockets` lines;
  - no AVC since the window start, with a `USER_CMD` control in the same window,
    once after the start and once at the end (`selinux.avc.end`, after
    kadmind's writes for bob's kpasswd); the daemons in `krb5kdc_t` /
    `kadmind_t`. `ausearch -ts` reads local time, so the window start is read
    from kdc's own clock in its local time (kdc runs UTC);
  - `listprincs` and `getprinc alice` identical before and after;
  - the strings check `none` on the manifest's programs, and red on a planted
    file;
  - from client2, MIT `kinit`, `kvno` and remote `kadmin` over UDP and over TCP,
    with the KDC's and kadmind's log lines;
  - bob's kpasswd there over UDP 464 (kdc refuses client2's TCP 464 for that one
    exchange) and back over TCP, with kadmind's two `chpw request from
    $FIELD_LAB_NET.22 for bob@KERBER.TEST: success` lines;
  - `kinit` on kdc against `::1` over UDP and TCP, and against `127.0.0.2` (a
    UDP reply leaves from the address its request was sent to).
- It records, not grades: the AS and TGS sizes, the preauth types offered, the
  AP-REP subkeys and the daemons' RSS. `scenarios/upgrade.expect` lists where
  they are known to differ from MIT's, with the record that shows each.
- It leaves client2 as it found it, and kdc on the ref's install with its
  checkout.

The scenarios after `upgrade` never reset kdc. Each resets its own client and
services, then checks that kdc runs the leg's KDC (`kdc.leg`; on the rust leg
also `kdc.ref`: the installed programs are the ref's build). Every check is a
"reproduced" row of its hand records with no clock window, no GUI and no
Windows. What differs between the legs and is already known is recorded as an
INFO line and listed in `scenarios/<name>.expect`, with its record and what
would remove it.

- **`services.sh`** (S2): from throwaway probe containers on services, (A) NFS:
  alice mounts `/users` `sec=krb5p`, `/media` and `/data` `sec=krb5i`, writes and
  reads, her files 10001:10001 on the client and on the server's disk; root (the
  `host/services` machine credential) reads `/data/fleet` and is squashed;
  ticketless bob is refused. (B) Keycloak: the kit's `check_spnego` gives `401`
  with `Negotiate`, then `302` with `code=` and a mutual token; Keycloak logs the
  `LOGIN` events. Also: services' three keytabs equal the KDC's keys, and the
  KDC's `ISSUE` lines for `nfs/` and `HTTP/`. Recorded: the probes' TGS
  transport and the `PREAUTH_REQUIRED` padata (from the kept capture). Not here:
  S2's decode of the RPCSEC_GSS replies and call counts.
- **`nfs-client.sh`** (R4 + R5, client2's legs): root's first touch mounts the
  three shares by the machine credential, and root is squashed with R4's error
  texts; alice's `kinit` into the kit's `FILE:/tmp/krb5cc_10001` (owner, label,
  FRIA, 24 h, renewable 7 d), her krb5p home and krb5i shares, 10001 on both
  sides; bob refused with R4's texts; R5's `check_spnego` without and with a
  ticket, the two requests by hand, Keycloak's `LOGIN` events from client2; the
  KDC's lines for client2; no SELinux denial on client2 but the kit's known
  `nfsidmap-client` one. Recorded: alice's AS preauth types and AS-REP size. Not
  here: R4's PROOF 3 (ticket expiry, a clock window) and client1's legs (GUI).
- **`sssd-login.sh`** (R2, headless on client1; never SDDM, never the kit's
  join): `pamtester` login through SSSD (`FILE:/tmp/krb5cc_10001` alice's,
  `user_tmp_t`, FRIA, 24 h, renewable 7 d); the renewal's shape at an sssd
  restart with alice's maxlife lowered to 15 min (renewed at once: FRIAT, 24 h
  again, renew-until and authtime kept); `passwd` through SSSD and kpasswd (the
  new password logs in, the old one is refused, then restored); `-allow_tix`
  (`CLIENT LOCKED OUT`, kinit's "credentials have been revoked"); `lldap_disabled`
  (the TGT is issued, the account is denied); the kit's own `--validate`. Every
  realm and directory change is undone, also when the scenario stops early.
  Recorded: the cache's size.
- **`pkinit.sh`** (PK, client2's MIT kinit and, in the rust leg, ours after it, against kdc, the L6 certificates, P-256): with no
  `pkinit_identity` both KDCs start and log MIT's `preauth pkinit failed to initialize:` line, and
  alice's certificate kinit is not offered PKINIT; with `[kdcdefaults]` `pkinit_identity` and
  `pkinit_anchors` there is no such line and alice's certificate gets a TGT; `kinit -n` gets an
  anonymous ticket (`WELLKNOWN/ANONYMOUS` is made for the cell when missing, and deleted after); an
  identity file that is not there gives MIT's `Cannot read certificate file '<file>': (null)`; the
  realm's `pkinit_identity` wins over `[kdcdefaults]`'; alice's certificate kinit and `kinit -n`
  through client2's request proxy send `[133, 16, 150, 149]` with PK-AS-REQ, ours as MIT's. When client2 also holds `alice-noeku` (alice's
  SAN, no extended key usage), its kinit is refused with 77 (`Inconsistent key purpose` in the KDC's
  verify-failure line), and with `pkinit_eku_checking = none` it gets a TGT. `alice-wrongsan` (another
  principal's SAN) is refused with `Client name mismatch` (75); `alice-unknownca`, from a CA client2
  trusts and the KDC does not, with `Failed to verify received certificate (depth 0): unable to get
  local issuer certificate` (70). alice's `pkinit_cert_match` rule decides her `alice.pem` kinit:
  `<KU>digitalSignature` and `<SAN>^alice@` get a TGT, `&&<KU>digitalSignature<SAN>^bob@` is
  refused with `Certificate mismatch` (66), and `<SUBJECT>(`, which `regcomp` refuses, with `Exec
  format error` (24). `alice-rsa`, an RSA 2048 certificate from an RSA CA both sides trust, gets a
  TGT, from MIT's kinit and, in the rust leg, ours. With the RSA KDC identity alice's certificate
  kinit, MIT's and ours, verifies the KDC's signed reply and gets a TGT. With an 8192-bit KDC key
  and a 3-prime key for alice, both made on kdc for the cell
  (`scripts/lib/pkinit-rsa-certs.sh`), each kinit gets a TGT and its time is recorded. With the KDC's
  and alice's keys on P-224, then P-384, P-521 and secp256k1 (`scripts/lib/pkinit-ec-certs.sh`), each kinit
  gets a TGT. With the KDC's realm at `pkinit_dh_min_bits = 4096`, each kinit's 2048-bit DH gets 65 and the
  KDC's groups, and it tries again with P-384 for a TGT, tracing MIT's lines. At `pkinit_dh_min_bits =
  1024` MIT's kinit fails to make its 1024-bit request on client2 and, with no password, ends with rc 1 (its
  pkinit line and the KDC's lines recorded); ours gets a TGT with 1024-bit DH from a KDC whose floor is 1024, and
  from the default 2048 it gets 65 and tries again with P-256. With four KDC certificates made
  on kdc for the cell (`scripts/lib/pkinit-kdc-certs.sh`), each kinit checks the KDC's certificate as MIT's
  does: another realm's krbtgt SAN is 76 (`KDC name mismatch`), a dNSName that `pkinit_kdc_hostname` names gets
  a TGT and another name 76, serverAuth is 77 unless `pkinit_eku_checking` is `kpServerAuth` or `none`, and a
  certificate without the digitalSignature key usage is 77. With alice's
  password on stdin, the KDC's refusal of a certificate ends kinit with rc 1 and MIT's message (`alice-unknownca`'s
  70, the `<SUBJECT>(` rule's 24, `alice-wrongsan`'s 75): once the PK-AS-REQ is made, MIT's kinit does not go on
  to the password. Under FAST armor (an anonymous ticket, `-T`) alice's certificate kinit runs pkinit inside the
  armored request and gets a TGT. Each `pkinit_anchors` value counts: with the KDC's CA in the second,
  alice's certificate kinit gets a TGT; with an anchors file holding no certificate no PK-AS-REQ is made,
  and the password on stdin gets a TGT. With `pkinit_identities` and `pkinit_anchors` in a profile of its own,
  alice's `kpasswd` gets its `kadmin/changepw` ticket by pkinit, MIT's and, in the rust leg, ours (kdc's
  build of `krb5-kpasswd` piped to client2's `~/pk/kpasswd`); with alice's TGT in the default ccache each
  kpasswd arms its request with it, the trace naming the cache in full. kdc.conf is restored with krb5kdc
  restarted at the end, also when the scenario stops early.
- **`kdc-profile.sh`** (CF, client2's MIT kinit against kdc): with kdc.conf's
  `[libdefaults] clockskew = 60` and client2's clock 120 s ahead (chronyd stopped,
  then started again to step it back) cfskew's AS-REQ is refused for skew, and
  with `clockskew = 600` and 400 s ahead it is accepted. cfskew is made
  `+requires_preauth` for the cells and deleted after: the lab's principals do
  not require preauth, so their AS-REQ has no timestamp to judge; the kinit
  trace's preauth module line is recorded. client2's copy of krb5.conf sets
  `kdc_timesync = 0` (the timestamp is client2's clock), `clockskew = 900` and
  `[plugins] clpreauth` `enable_only = encrypted_timestamp` (SPAKE, which the
  lab enables, sends no timestamp), so only the KDC's
  skew decides. With `clockskew = 60` and kadmin restarted on it, cfpw's kpasswd
  from client2 120 s ahead is refused for its authenticator's time; cfpw is made
  `-requires_preauth`, so its changepw ticket comes without a timestamp to judge.
  A second realm stanza (`DUMMY.TEST`, `max_life = 1h`) leaves alice's TGT life
  as it was. An `include` line naming a file whose KERBER.TEST stanza sets
  `max_life = 2h` makes it 7200 s, and `Max_Life = 1h`, a name MIT matches only as
  written, leaves it as it was. Two `[libdefaults]` `permitted_enctypes` lines
  (aes256-cts-hmac-sha1-96, then aes128-cts-hmac-sha1-96) leave the KDC the
  first: alice's kinit asking for aes256 alone is issued and one asking for
  aes128 alone is refused. An empty first `permitted_enctypes` line permits no
  enctype, so the aes256 kinit is refused too. REP2a restarts kadmin with iprop
  on and `[logging] debug` (MIT logs the line it greps at debug), and probes it
  from kdc with an RPC call of procedure 0 under AUTH_NONE (`lib/rpc-probe.py`):
  with `iprop_port = 749`, kadmind's own port, the iprop listener is not added
  ("Address already added to server") and the iprop program is PROG_UNAVAIL
  there while kadm5 is still served (AUTH_TOOWEAK); with `iprop_port = 754` it
  listens on 464, 749 and 754, and each RPC port serves both programs; with
  `KADMIND_ARGS=-proponly` it listens on 754 alone, where kadm5 is PROG_UNAVAIL;
  and with `-port 749` and a krb5.conf (named by `KRB5_CONFIG` in
  `/etc/sysconfig/kadmin`) whose `admin_server` is `kdc.kerber.test:754`, the MIT
  leg records the TCP ports kadmind takes and kadm5's answer on 749 and on 754,
  and the rust leg must give the same (this run's MIT leg, else
  `runs/mit-latest`).
  Each cell starts from the saved kdc.conf (and `/etc/sysconfig/kadmin`), which
  is restored with krb5kdc and kadmin restarted at the end, also when the
  scenario stops early. Then CF.e0 (`lib/profile-opens.sh`): strace on kadmind while
  client2 changes cfpw's password and runs a kadmin session, and on a second
  kpropd (port 7754, its own kdc.conf, database, keytab and ACL, stopped and
  removed after) while kdc's kprop sends it the realm. Each must take a
  request, and neither may open krb5.conf or kdc.conf for one; a program a
  child executes (MIT kpropd's `kdb5_util load`) is not counted. strace is
  installed on kdc when it is missing.
- **`kdb-writes.sh`** (SW, MIT kinit and kadmin from client2): `swlock`, under a
  policy with `maxfailure 10`, fails kinit three times, kadmind changes another
  principal twice, `swlock` fails twice more and kadmind writes once more:
  `getprinc` shows five failed attempts, so no kadmind write puts a stale count
  back over the KDC's. A `cpw` the principal's policy refuses leaves its keys,
  and the next `cpw -randkey` changes them. A KD block checks `kdb5_util dump`'s
  POSIX-ERE name filter. A KA block checks kadmin as MIT has it: `getprivs`
  names all four privileges whoever asks; a principal with no `kadm5.acl` line
  is refused in MIT's words; `cpw -keepold` keeps every key version for an admin
  and five for a principal changing its own; `kadmin.local` parses and refuses
  dates and intervals as MIT's getdate does. A KR block probes kadmind's RPC
  layer from kdc (`lib/rpc-probe.py`): a call is authenticated by its flavor
  before its program is looked up, AUTH_UNIX's bounds and a credential or
  verifier past 400 bytes are MIT's, kadm refuses a weak flavor with MIT's log
  line, and each time the same connection answers the next call; a capture of
  749 shows MIT's kadmin on RPCSEC_GSS (flavor 6). The scratch principals and
  policies go at the end, also when the scenario stops early.
- **`ticket-flags.sh`** (TF, MIT kinit and kadmin from client2): principal, password
  and server expiry; forwardable, proxiable, renewable and postdate, and the flag
  refusals; policy length, classes, history, lockout and minimum life; aes-sha2
  (etype 20) with MIT's kinit against this leg's KDC. Scratch principals and
  policies are removed at the end, and `kadmin/changepw`'s
  password-changing-service flag is restored, also when the scenario stops early.
- **`client-tools.sh`** (CT, client2's kinit, klist, kvno, kdestroy, ktutil, kswitch and kpasswd:
  MIT's, and in the rust leg ours from kdc's build, run by path): the reference client kit's calls
  on FILE: caches and on the default `FILE:/tmp/krb5cc_%{uid}`, `kinit -k -t` with `-c` and
  with `KRB5CCNAME`, `klist -k` as the kit parses it. Each request kinit and kvno send goes
  through `lib/kdc-req-proxy.py` on client2 (request shapes only), and ours are
  compared with MIT's. CR: client referrals, from made-up realms whose KDC is
  `lib/kdc-rewrite-proxy.py refer` (68 and 6 followed with `-C`, the password asked for the
  rewritten client; no `-C`, no restart; a referral loop stops after 16 requests). Also:
  MIT's klist and kvno on our caches and ours on MIT's, DIR:
  collections and kswitch, ktutil's v1 and v2 keytabs (`lib/kt-records.py`), `+needchange`,
  and the refusals in MIT's text. The request shapes of FAST under `-T` (its outer till
  zero), SPAKE with `preferred_preauth_types = 151`, the preauth cascade, the enctypes
  nothing configures, `kvno -U -P`, and no `ticket_lifetime` with and without `-r 12h`;
  kpasswd refused by a minimum-length policy; MIT's `krb5_cc_remove_cred`
  (`lib/cc-remove.py`) on a cache ours wrote. The rows run with `LC_ALL=C`, so the dates read alike; one INFO pair records the session's own
  locale. Scratch principals are removed at the end.
- **`kpasswd.sh`** (KH, client2 against kdc's 464; `lib/setpw.py` drives MIT's
  libkrb5): admin/admin sets a fresh principal's password (0, kvno + 1); an
  unprivileged user is refused (5, kvno kept); a self change with a changepw
  ticket from the TGS is refused (7); a password holding a NUL (`--frame`) keys
  the part before it; with the database bound read-only the reply is MIT's text
  with no path (2), and with it moved aside the AP-REQ is not read (3); kpasswd's
  own error frame sent back (`lib/udp-send.py`): MIT answers it, ours does not,
  and the same for an AP-REQ that doesn't decode;
  kadmin/changepw's own change and admin/admin's change of krbtgt: MIT allows
  both, ours answers 5 with the kvno kept. MIT's answers to those three are INFO
  lines (`scenarios/kpasswd.expect`); the rest are graded on both legs. The
  database is unmounted and moved back, also when the scenario stops early.
- **`load.sh`** (LD, the same input on both legs): `loadgen` (`FIELD_LOADGEN`, the ref's `target/release/loadgen`, built with `--features krb5-kdc/test-hooks`)
  runs AS + TGS from client2 with `FIELD_LOAD_WORKERS` (8) workers for the profile's seconds, while one MIT
  `kadmin` session keeps a pool of 200 `lt-NNNNN` (adds up to 200, then deletes the oldest and adds the next, so the
  realm keeps its size) at `FIELD_LOAD_WRITES` (2) commands per second and MIT `kinit` + `kvno` sample before,
  mid-load and after. Graded: `err=0`, every add and delete acknowledged, the last 200 adds listed, no restart, both
  daemons active, no panic in their journal; the KDC's `RssAnon` every 5 s up to the load's end (within 30 s),
  bounded on the rust leg (last <= first * 1.5 + 33 MiB, slope <= 0.05 MiB/s from 300 s, which must settle from
  1200 s of load) and recorded on MIT's (`load.expect`).
- **`restart.sh`** (RW): MIT `kadmin` from client2 adds `rw-<hex>` (a generated password, on stdin only); after
  the acknowledgment both daemons' main processes are SIGKILLed and started again (new pids, 88 and 749
  listening); MIT `kinit` with that password; kdc's own `kdb5_util dump` loads into MIT's on kdc2, whose
  `getprinc` finds the principal.
- **`kdc-hostile.sh`** (KH, `lib/kdc-hostile.py` from client2): eight cells at port 88, MIT's
  `net-server.c` the oracle: K1a/K1b a TCP length past the 1 MiB - 4 cap, K2 the length's high bit, K3 46
  idle connections then a request (MIT keeps 45), K4a/K4b UDP garbage and a cut AS-REQ, K5a 20000 PA-DATA,
  K5b a req-body longer than its frame. Each cell must be sent; its outcome (a reset included) and its log lines
  are INFO rows compared with MIT's; after each, the same KDC process, active, no restart, RssAnon grown under 64 MiB,
  and a normal MIT `kinit`.
- **`otp-default.sh`** (OD): otpdef with `otp = "[]"` (one DEFAULT token) and no `[otp]` stanza, so MIT's
  DEFAULT type is `KDC_RUN_DIR/DEFAULT.socket`, where nothing listens. MIT `kinit -T` (armor: a keytab
  `kinit` of otparm), pinned to the otp module, must offer PA-OTP-CHALLENGE, answer it and be refused, not time
  out, with none of the otp module's earlier stages logged (so the request reached the DEFAULT server); the offer,
  the module's result, the errors, the time (bucketed) and the log lines are compared with MIT's.
- **`rd-safe.sh`** (RS): `rd-sweep cases` (`FIELD_RDSWEEP`, built with `--features krb5-admin/test-hooks`)
  on client2, answered by MIT's `krb5_rd_req`/`rd_priv`/`rd_safe` (`scripts/oracle/rd-priv-oracle.c`,
  built on the host from the ref against Fedora 43's krb5-devel 1.22.2) first, then by ours (`rd-sweep
  judge`), with the nightly gate container's libdefaults. MIT must take the pristine cases and KRB-SAFE-BODY's
  seq-number with a needless leading 00 octet; ours must answer every case as MIT does.
- **`replica.sh`** (REP legs 1 and 2: an MIT primary on kdc, the leg's replica on
  kdc2): iprop is turned on in kdc's realm for the run, on port 754 (on 749 MIT's
  kadmind keeps only its own program, and Fedora's SELinux lets kadmind bind
  754), with `kiprop/kdc2` given `p`; kdc2 gets its keytab and the primary's
  stash by an ssh pipe from kdc to kdc2, never a file on this host, and its
  kpropd runs with `-d` from the ssh session. In the rust leg the ref's krb5kdc,
  kpropd, kdb5_util and kadmin.local come from kdc, where `upgrade` built them,
  before kdc is reset (without them the leg stops there), and MIT's `kproplog`
  reads kdc2's update log. Graded on both legs: the first sync, the full resync
  kpropd asks for at its start, then `kprop -f` of a plain `kdb5_util dump`
  refused, as MIT's iprop replica loads only an iprop dump, with kpropd's lines
  for it the MIT leg's on the rust leg (the pid and the socket's fd masked; this
  run's MIT leg, as `runs/mit-latest` keeps only `checks.tsv`), and a kinit
  through kdc2 alone (REP.1); a `kpropd.acl` without the primary refused as MIT's
  (REP.4); six changes arriving within two polls, with equal `getprinc` lines and
  one `kproplog -h` serial (REP.2); each KDC keeping its own lockout count (REP.6)
  and kdc2 keeping it through a `setstr` (REP.7); `get_updates permission denied`
  without `p`, after which kpropd bails and exits (REP.5); a restarted kpropd
  asking from its last serial, with no full resync (REP.8). REP.3 (a policy) is
  recorded on the MIT leg: whether kpropd asked for a full resync, and whether the
  policy and the principal under it reached kdc2. The rust leg must say the same
  as this run's MIT leg, else `runs/mit-latest`; with neither it fails, so give
  `--leg both`.

`scenarios/klldap-swap.sh` runs KLLDAP on the `klldap` lab VM's docker (`.30`; it
ran on this host's docker before). It needs, from `field.env`:
the KLLDAP checkout and its pin (`FIELD_KLLDAP_REPO`, `FIELD_KLLDAP_PIN`), the
phase-80 fixture (`FIELD_KLLDAP_FIXTURE`) and Zepmann/lldap-cli
(`FIELD_LLDAP_CLI`). All three are only read; the source is `git archive` of the
pin (`--no-optional-locks`), never a copy of the checkout's working tree.

- **`--leg mit`** (f-F3-mit): KLLDAP's image as its `make test` recipe builds
  it, with MIT `krb5-server` inside.
- **`--leg rust`** (f-F3), first:
  - the ref built in AlmaLinux 10, KLLDAP's base: the doc's Prerequisites
    mapped to AlmaLinux (gcc, make, lld; rustup from its installer), Build's
    block from the archive's docs/install.md without `git clone` and
    `cd kerber-rust`, then `make install DESTDIR=<staging> PREFIX=/usr`;
  - the strings check `none` on the staged programs and red on a planted file;
    their glibc floor no higher than the image's glibc;
  - KLLDAP's image built again (the MIT one, for the dump), and F3's one
    Dockerfile hunk: `krb5-server` out, `krb5-workstation` and `libkadm5`
    kept, the staging copied in, `/usr/sbin` and `/usr/lib` back to 0555. The
    swapped image is checked: no `krb5-server`, the modes and owners of its
    directories as in the MIT image, `sha256sum -c` of the install manifest;
  - the fixture's KDC migrated as docs/install.md "In a container" says, its
    first three blocks taken from the archive by heading and run in one session
    (block 2's `docker stop` is not run: no container runs the copy). Every
    command must exit 0, and the loaded realm lists the dump's principals.
- **Both legs:**
  - KLLDAP's live-KDC FFI lane, `gate/kdc-sandbox.sh` with
    `cargo test -p lldap-kerberos -- --ignored`, as uid 1000 on the two MIT
    client libraries F3-MIT used: AlmaLinux 10's 1.21.3 (the image's) and
    Fedora 43's 1.22.2. The rust leg's environments have `krb5-server` removed
    and the staging in its place; the lane must run our `kdb5_util`,
    `kadmin.local`, `krb5kdc` and `kadmind`, `/usr/sbin/kadmin.local` too.
  - the image booted once with fresh volumes, for the observations;
  - `gate/run-gate.sh`, all phases, unchanged. Phase 80 takes the fixture's
    data as it is, so its pinned `key_seed` fails the same two lines on both
    legs; the check is that those two are the only lines not PASS. Its KDC is
    the fixture's (mit) or the migrated copy (rust);
  - phase 80 again on a copy of the data with a fresh `key_seed`: 4 of 4.
- **`--leg rust`, last** (both gate runs have served from the migrated
  copy): the doc's fourth block, which removes the dump, its
  `.dump_ok` and MIT's `mit-db2`, run in a session that has block 1's `VOLUME`
  and `NEW_IMAGE`. It must exit 0, the three names must be gone, and
  `listprincs` must still list the principals the load made.
- **Against the MIT leg** (rust leg): this run's MIT leg, else
  `runs/mit-latest/klldap-swap/mit/`. The gate table line by line, the lanes'
  pass counts, and `/app/lldap` and `kerberos_manager` byte for byte. The table
  comparison masks the docker bridge address and LLDAP's two audit-log row
  counts, which the gate reads from a copy of the live database (one rerun on
  the same image gave 4 `policy_change` rows where F3-MIT's had 3). With no MIT
  leg to compare with, each comparison is NOT-RUN, and fails: a run is
  `--leg rust` unless told otherwise, so until a weekly MIT leg writes
  `runs/mit-latest/`, give `--leg both`.
- **Records**, besides `record.txt` and `checks.tsv`: `logs/` (each build, lane
  and gate run, redacted), `gate-table.txt`, `ffi.counts` and `app.sha256`, the
  files the comparison reads.
- **Observations**, not graded: the image's MIT packages, its listening
  sockets, its log files' modes, its KDC directory, the JSON lines in
  `docker logs`, and the lane sandbox's admin/admin attributes.
  `scenarios/klldap-swap.expect` lists the known differences, each with its
  record and the package or decision that owns it.
- **Where things run:** every docker command, the ref build, the lanes and the
  gate run on the `klldap` VM, reached with `lab.sh ssh klldap`, where `jq` (for
  lldap-cli) lives. The inputs are generated on the host and pushed to the VM
  over the lab key -- the source as `git archive` of the pin, the fixture as a
  tar -- and a postflight checks the host's own docker is unchanged, so nothing
  built or ran there.
- **Resources:** on the VM, images, containers, volumes and networks are named
  `kerber-field-<run id>-<leg>…` and removed at the end; BuildKit's cache stays,
  and makes a run after the first one fast. The ref's build and the lanes run
  under `nice` and `--cpus 4` (the VM's vCPUs); BuildKit's image builds take no
  CPU cap. The VM keeps the run's scratch under `/var/tmp/kf-<run id>-<leg>`
  (removed at the end) and a rustup/cargo cache under `/var/tmp/kf-cache` (kept
  across runs), so only the first run downloads the toolchains and crates.
  With a cold cache, or after `quay.io/almalinuxorg/10-minimal` moves (KLLDAP's
  Dockerfile does not pin it), KLLDAP's image build compiles everything again.
  F3-MIT's took 9 min with its first stage cached. A cold build was still
  compiling at the 900s default, so `klldap-swap.sh` allows that step 3600s
  and the scenario 5400s (`IMAGE_CMD_LIMIT`, `# field-limit`).
- **Secrets:** each leg makes its own (the fixture's admin password, the fresh
  `key_seed`, the boot's LLDAP secrets) on the host, never printed, and pushes
  them to a `…-secrets` directory beside the VM scratch, 0700, outside the tree
  the builds and lanes mount. The boot reads them with `--env-file`, and the
  gate reads the admin password from that directory and passes it to its own
  containers on `docker run`'s command line, as it is written. A last check
  scans the records (each built image's `docker history` among them) for those
  values, the fixture's `key_seed` and its admin keytab's keys, with its planted
  control; and the VM scratch for the boot's secrets and the admin password, by
  file name only.

## Cadence

The field suite is dispatched by hand, never by a timer (see the end of this
section). Every command names the branch or tag with `REF`: `main`, or a tag such
as `v1.2.0`.

- **Nightly** (`make field PROFILE=nightly LEG=both REF=main`, about 30 min),
  at each package landing, the MIT leg first so a regression shows against the
  parent build the same day.
- **Weekly** (`make field PROFILE=weekly LEG=both REF=main`, about 1.6 h), once a calendar week and again before a release re-pass.

Which scenarios a profile runs is `run.sh`'s `PROFILES` and the Scenarios table's
Profiles column; `install` runs last, as it resets kdc. Any passing MIT leg, in
any profile, refreshes `runs/mit-latest/`, which a later `--leg rust` run compares
against (the `run.sh` examples are under *Field runs* above).

**A REGRESSION opens a package.** A difference a scenario's `.expect` lists is
KNOWN; any other difference between the rust leg and MIT, or a row that was green
and is now red, is a finding -- fix it with a package against the product or the
scenario, never by editing an `.expect` so the red passes.

The run holds the lab lock (*Field runs* above), so one runs at a time, and its
host checks (`post.host.tmp`, `post.secret.scan`) must stay green.

**After the release re-pass**, a burn-in of seven consecutive nightly runs on the
frozen release candidate (the same sha every night) plus one weekly (the re-pass's
weekly counts), all green, is the last gate before the cut. Any change to the
candidate restarts it, and a REGRESSION stops it and becomes a package. It is
calendar time, dispatched like any other run.

**No timer, by design.** A standing constant keeps the daemons, the systemd units
and the field runs on the lab VMs and never touches this host's setup; and no lab
VM can host a scheduler, because `run.sh` drives libvirt and the VMs over ssh from
this host, and giving a VM that access would open a new path into it. Scheduled
runs, if they are wanted, are a separate decision with their own design, so no
unit file is shipped.

## What `up` builds

- **Cloud VMs (`kdc`, `services`, `client2`, `klldap`, `mitd3`):**
  - Disk: a qcow2 overlay on the Fedora 43 Cloud Base image (`43-1.6`).
  - Seed: a NoCloud ISO (`cidata`) rendered from `cloud-init/<vm>.user-data`
    and `cloud-init/network-config.*`.
  - cloud-init sets the FQDN hostname and timezone UTC. It creates user `lab`
    (wheel, NOPASSWD sudo, the lab key, a console password; no SSH password
    login), upgrades all packages, and installs `chrony qemu-guest-agent
    tcpdump jq bind-utils tar rsync`. `services` also gets `podman`,
    `klldap` gets `moby-engine` (KLLDAP is Docker-only), `kdc` gets
    `nftables` plus its LAN NIC confinement, and `mitd3` gets MIT's build
    dependencies (`gcc make bison byacc openssl-devel perl python3`).
  - chronyd and the guest agent are enabled, and on `klldap` also
    `docker.service`.
- **`client1`:**
  - Installed unattended from the Fedora Kinoite 43 ISO with
    `kickstart/client1-kinoite.ks`. Its payload is the ISO's embedded ostree
    repo, the same `ostreesetup` line as the ISO's own
    `interactive-defaults.ks`.
  - The installer kernel boots directly with `inst.ks=hd:LABEL=OEMDRV:/ks.cfg`,
    and the kickstart rides on a small ISO labelled `OEMDRV`. The kickstart
    powers off at the end. `lab.sh` then drops the direct kernel boot, ejects
    the media and boots from disk.
  - Same `lab` user and key; `sshd` and `chronyd` enabled.
  - `xconfig --startxonboot` makes it boot to SDDM like a graphical install.
    Kinoite is KDE, so the plan's "GDM" is SDDM here.
  - After the first boot, `lab.sh` runs `rpm-ostree upgrade` and reboots,
    because the fleet runs updated deployments. The ISO's deployment stays as
    the rollback. Set `KERBER_LAB_KINOITE_UPGRADE=0` to skip this.
  - No packages are layered, so client1 is the stock Kinoite deployment until
    the kit layers its own. That means no guest agent, tcpdump or jq.
- **Media:** checked against Fedora's CHECKSUM files. `lab.sh` verifies the
  signature with the Fedora 43 key (`C6E7F081CF80E13146676E88829B606631645531`)
  and then the SHA-256, before it uploads anything into the pool.
- **Firmware:** every VM boots with SeaBIOS (BIOS), so internal snapshots work.
  libvirt does not take internal snapshots of UEFI/pflash guests.

### The VMs at snapshot `base` (built 2026-10-01)

| | kdc / services / client2 | client1 |
| --- | --- | --- |
| OS | Fedora 43 Cloud (`VARIANT_ID=cloud`), `dnf upgrade`d | Fedora Kinoite `43.20261001.0` (ostree `fedora:fedora/43/x86_64/kinoite`), rollback `43.1.6` |
| Kernel | 7.2.8-100.fc43 | 7.2.8-100.fc43 |
| MIT krb5 | `krb5-libs-1.22.2-4.fc43` only (no server, no workstation) | `krb5-libs-1.22.2-4.fc43`; `/etc/krb5.conf` has `includedir`, default ccache `KCM:` |
| Related packages | `sssd-client`, `openssh-server`, `podman` (Fedora Cloud ships podman) | `gssproxy-0.9.2`, `nfs-utils-2.8.7`, `sssd-client` (no `sssd`/`sssd-krb5`), Firefox 156, SDDM |
| Firewall | none (Fedora Cloud has no firewalld) | firewalld, zone `FedoraWorkstation` |
| SELinux | enforcing | enforcing |
| Time | UTC, chronyd on `2.fedora.pool.ntp.org` (through the NAT) | same |

`klldap` (built 2026-10-02, about 6 minutes) is the cloud column plus
`moby-engine` 29.6.2 (containerd 2.2.8, runc 1.5.2) with `docker.service`
enabled. Fedora's unit starts dockerd with `--selinux-enabled`, so containers
run as `container_t`. The image's `podman` stays installed.

`mitd3` is the cloud column plus MIT's build dependencies and, at its snapshot
`base`, still no Kerberos server software.

### `mitd3`: upstream MIT with des3

Fedora's MIT krb5 (`krb5-libs-1.22.2-4.fc43`, on every other VM) has no
`des3-cbc-sha1`: `krb5_c_valid_enctype` is 0 for it, `kadmin.local addprinc
-e des3-cbc-sha1:normal` silently makes only the default AES keys, and
`ktutil addent -e des3-cbc-sha1` says "Bad encryption type". Upstream MIT 1.22.2
has the type, so the one oracle for des3 long-term keys is a build of
upstream's release tarball, `krb5-1.22.2.tar.gz` with the sha256 pinned in
`harness/Dockerfile`. It is built on `mitd3` under `/opt/mit-1.22.2`, with its
sysconfdir and localstatedir under `/opt/mit-1.22.2` as well, so that it reads
nothing of `/etc/krb5*`. The VM takes the tarball over ssh stdin (it never
reaches web.mit.edu); its only network use is the Fedora repos of cloud-init.
The snapshot `mit-d3` carries the build and the private realm `D3.TEST`.
`lab.sh up mitd3` builds only this VM, and adds its DHCP lease and DNS record
to a network defined before it joined the table (`net-update`, no restart).
`check` asks every VM for `mitd3.kerber.test` as well as the other field names.
`reset` with no snapshot name leaves this VM on `mit-d3`.

## Where things live

| What | Where | In git |
| --- | --- | --- |
| Network XML, cloud-init and kickstart templates, `lab.sh` | `harness/field/` | yes |
| The field runs: `run.sh`, `lib/`, `scenarios/`, `baseline.env`, `field.env.example` | `harness/field/` | yes |
| Verified Fedora images, signed CHECKSUM files | `~/kerber-lab/images/` | no |
| Lab SSH key (`lab_ed25519`, 0600) and `known_hosts` | `~/kerber-lab/ssh/` | no |
| Console password and its SHA-512 crypt; the realms' passwords and keytabs | `~/kerber-lab/secrets/` | no |
| The field runs' records and `index.tsv` | `~/kerber-lab/runs/` | no |
| The field runs' inputs (`field.env`, 0600) and the lab lock (`state/lab.lock`) | `~/kerber-lab/` | no |
| Rendered seeds and kickstart (they hold the key and the hash) | `~/kerber-lab/seeds/` | no |
| VM disks, seed ISOs, the base image, the Kinoite ISO | pool `kerber-lab`, `/var/lib/libvirt/images/kerber-lab/` (root) | no |

- **`~/kerber-lab`:** mode 0700. Set `KERBER_LAB_HOME` to move it; it must be a
  path the host sees too (anything under `$HOME` is).
- **Templates:** they hold only placeholders (`@SSH_PUBKEY@`,
  `@LAB_PASSWD_HASH@`, `@LAB_MAC@`, `@LAN_MAC@`).
- **Console password:** for `virsh console` or the SPICE desktop when ssh is
  not an option. SSH accepts only the key.

## Isolation

- **Host:** the lab never touches `/etc/krb5.conf` or, from a
  distrobox, `/run/host/etc/krb5.conf`, the libvirt `default` network, other VMs, or host
  networking. libvirt's own firewall rules for `virbr-kerber` are the only
  host-side network change.
- **Secrets:** none enter git or field records.
- **Libvirt objects:** every one is named `kerber-lab` or `kerber-*`.
  `pool-build` created the standard libvirt directory `/var/lib/libvirt/images`
  as the pool's parent. `destroy` leaves it, empty.
