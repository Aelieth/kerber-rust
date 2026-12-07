use std::cell::{Cell, RefCell};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;

use krb5_types::HostAddress;

/// Runs inline on the serving thread: never block.
pub trait AdminEvents: Send + Sync {
    fn event(&self, event: &AdminEvent);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminService {
    Kadm5,
    Kpasswd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminOutcome {
    Done,
    Denied,
    HostRefused,
    Failed,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct AdminEvent {
    pub service: AdminService,
    pub op: &'static str,
    pub client: String,
    pub target: Option<String>,
    pub peer: Option<HostAddress>,
    pub outcome: AdminOutcome,
    pub code: i64,
}

impl AdminEvent {
    pub(crate) fn new(
        service: AdminService,
        op: &'static str,
        (client, target): (&str, Option<String>),
        peer: Option<&HostAddress>,
        (code, refused): (i64, Option<AdminOutcome>),
    ) -> Self {
        let outcome = match code {
            0 => AdminOutcome::Done,
            _ => refused.unwrap_or(AdminOutcome::Failed),
        };
        Self {
            service,
            op,
            client: client.to_owned(),
            target,
            peer: peer.cloned(),
            outcome,
            code,
        }
    }
}

thread_local! {
    static SINK: RefCell<Option<Arc<dyn AdminEvents>>> = const { RefCell::new(None) };
    static REFUSED: Cell<Option<AdminOutcome>> = const { Cell::new(None) };
}

pub(crate) fn set_thread_events(sink: Option<Arc<dyn AdminEvents>>) {
    SINK.with(|slot| *slot.borrow_mut() = sink);
}

pub(crate) fn send(event: impl FnOnce() -> AdminEvent) {
    let Some(sink) = SINK.with(|slot| slot.borrow().clone()) else {
        return;
    };
    let event = event();
    let _ = catch_unwind(AssertUnwindSafe(|| sink.event(&event)));
}

pub(crate) fn mark_refused(by: AdminOutcome) {
    REFUSED.set(Some(by));
}

pub(crate) fn take_refused() -> Option<AdminOutcome> {
    REFUSED.take()
}
