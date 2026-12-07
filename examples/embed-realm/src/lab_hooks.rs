//! Lab hooks (`test-hooks`): `--events FILE` appends one line per KDC audit call and admin event;
//! `--idle-timeout SECS` sets the KDC's and kadmind's idle limits.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use krb5_admin::{AdminEvent, AdminEvents};
use krb5_kdc::{AuditState, KdcAudit};
use krb5_types::{HostAddress, PrincipalName};

#[derive(Default)]
pub struct Hooks {
    pub events: Option<Arc<EventsFile>>,
    pub idle_timeout: Option<Duration>,
}

impl Hooks {
    pub fn take(progname: &str, argv: Vec<String>) -> (Vec<String>, Self) {
        let mut rest = Vec::with_capacity(argv.len());
        let mut hooks = Self::default();
        let mut args = argv.into_iter();
        while let Some(arg) = args.next() {
            if arg == "--events" {
                let Some(path) = args.next() else {
                    crate::cannot_start(progname, "--events needs a value");
                };
                let opened = EventsFile::open(&path);
                let file = opened.unwrap_or_else(|e| {
                    crate::cannot_start(progname, &format!("{e} while opening {path}"))
                });
                hooks.events = Some(file);
            } else if arg == "--idle-timeout" {
                let Some(secs) = args.next().and_then(|v| v.parse().ok()) else {
                    crate::cannot_start(progname, "--idle-timeout needs whole seconds");
                };
                hooks.idle_timeout = Some(Duration::from_secs(secs));
            } else {
                rest.push(arg);
            }
        }
        (rest, hooks)
    }
}

pub struct EventsFile(Mutex<File>);

impl EventsFile {
    fn open(path: &str) -> std::io::Result<Arc<Self>> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Arc::new(Self(Mutex::new(file))))
    }

    fn line(&self, text: &str) {
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = writeln!(file, "{text}");
    }

    fn kdc(&self, op: &str, success: bool, s: &AuditState) {
        let client = name(s.ticket_client.as_ref(), s.ticket_client_realm.as_deref())
            .or_else(|| name(s.req_client.as_ref(), s.req_client_realm.as_deref()));
        let target = name(s.req_server.as_ref(), s.req_server_realm.as_deref());
        let code = s
            .error_code
            .map_or_else(|| "-".to_owned(), |c| c.to_string());
        self.line(&format!(
            "kdc op={op} req_id={} client={} target={} peer={}:{} success={success} code={code} \
             kdc_options={:#010x}",
            s.req_id,
            client.as_deref().unwrap_or("-"),
            target.as_deref().unwrap_or("-"),
            addr(s.cl_addr.as_ref()),
            s.cl_port,
            s.kdc_options,
        ));
    }
}

fn name(n: Option<&PrincipalName>, realm: Option<&str>) -> Option<String> {
    n.map(|n| n.unparse_with_realm_lossy(realm.unwrap_or("")))
}

fn addr(a: Option<&HostAddress>) -> String {
    let bytes: &[u8] = a.map_or(&[], |a| a.address.as_ref());
    if let Ok(v4) = <[u8; 4]>::try_from(bytes) {
        Ipv4Addr::from(v4).to_string()
    } else if let Ok(v6) = <[u8; 16]>::try_from(bytes) {
        Ipv6Addr::from(v6).to_string()
    } else {
        "-".to_owned()
    }
}

impl KdcAudit for EventsFile {
    fn name(&self) -> &'static str {
        "lab-events"
    }
    fn as_req(&self, success: bool, state: &AuditState) {
        self.kdc("AS_REQ", success, state);
    }
    fn tgs_req(&self, success: bool, state: &AuditState) {
        self.kdc("TGS_REQ", success, state);
    }
}

impl AdminEvents for EventsFile {
    fn event(&self, e: &AdminEvent) {
        self.line(&format!(
            "admin service={:?} op={} client={} target={} peer={} outcome={:?} code={}",
            e.service,
            e.op,
            e.client,
            e.target.as_deref().unwrap_or("-"),
            addr(e.peer.as_ref()),
            e.outcome,
            e.code,
        ));
    }
}
