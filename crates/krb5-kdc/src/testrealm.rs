//! KERBER.TEST, the documented realm.

use super::{Acl, Error, PrincipalStore, admin_id_for_realm, bootstrap_realm};
use krb5_types::PrincipalName;

pub const TEST_REALM: &str = "KERBER.TEST";
pub const TEST_USER: &str = "user";
pub const TEST_USER_PASSWORD: &[u8] = b"userpassword";
pub const TEST_ADMIN: &str = "admin";
pub const TEST_ADMIN_PASSWORD: &[u8] = b"adminpassword";
pub const TEST_HOST: &str = "testhost.kerber.test";
pub const TEST_SUPPORTED_ENCTYPES: [krb5_crypto::EncryptionType; 4] = [
    krb5_crypto::EncryptionType::Aes256CtsHmacSha196,
    krb5_crypto::EncryptionType::Aes128CtsHmacSha196,
    krb5_crypto::EncryptionType::Aes256CtsHmacSha384192,
    krb5_crypto::EncryptionType::Aes128CtsHmacSha256128,
];

#[must_use]
pub fn documented_host() -> PrincipalName {
    PrincipalName::new(PrincipalName::NT_SRV_HST, ["host", TEST_HOST])
}

#[must_use]
pub fn documented_kiprop() -> PrincipalName {
    PrincipalName::new(PrincipalName::NT_SRV_HST, ["kiprop", TEST_HOST])
}

#[must_use]
pub fn documented_admin_id() -> String {
    admin_id_for_realm(TEST_REALM)
}

#[cfg(any(test, feature = "test-hooks"))]
pub const TEST_MASTER_PASSWORD: &[u8] = b"masterpassword";

#[cfg(any(test, feature = "test-hooks"))]
pub fn map_memory_ulog(
    store: &mut PrincipalStore,
    entries: u32,
    role: crate::IpropRole,
) -> Result<krb5_crypto::ProtocolKey, Error> {
    let realm = store.realm().to_owned();
    let master = crate::master_key_from_password(
        &realm,
        TEST_MASTER_PASSWORD,
        crate::default_master_etype(),
    )?;
    if store.get(&format!("K/M@{realm}")).is_none() {
        let km = crate::create_realm(&realm, None, &master, 1)?
            .get_raw(&format!("K/M@{realm}"))
            .cloned()
            .ok_or(Error::NotFound)?;
        store.debug_insert(km)?;
    }
    let ulog = crate::Ulog::memory(entries).map_err(|e| Error::Db {
        kind: std::io::ErrorKind::Other,
        text: e.to_string(),
    })?;
    store.set_ulog(ulog, role);
    Ok(master)
}

pub fn bootstrap_documented() -> Result<(PrincipalStore, Acl), Error> {
    bootstrap_realm(
        TEST_REALM,
        TEST_USER,
        TEST_USER_PASSWORD,
        TEST_ADMIN,
        TEST_ADMIN_PASSWORD,
    )
}

mod test_plugins;

pub use test_plugins::{
    DemoPolicy, DemoPreauth, GREET_AD_TYPE, GREET_TEXT, GreetAuth, TestAudit, TestPolicy,
};

pub fn errors_logged(run: impl FnOnce()) -> Vec<String> {
    let seen = std::sync::Arc::new(ErrorLog::default());
    tracing::subscriber::with_default(std::sync::Arc::clone(&seen), run);
    std::mem::take(
        &mut *seen
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

#[derive(Default)]
struct ErrorLog(std::sync::Mutex<Vec<String>>);

impl tracing::Subscriber for ErrorLog {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() == tracing::Level::ERROR
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = Fields(String::new());
        event.record(&mut line);
        let mut seen = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        seen.push(line.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        use std::fmt::Write as _;
        let _ = write!(self.0, "{}={value:?} ", field.name());
    }
}
