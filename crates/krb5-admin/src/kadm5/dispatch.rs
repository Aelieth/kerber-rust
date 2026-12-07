use krb5_kdc::host::{Caller as HostCaller, HostPrepared, Operation, WriteIntent};
use krb5_kdc::{KDB_LOCKDOWN_KEYS, SharedDump as SharedStore};
use krb5_types::{HostAddress, PrincipalName};

use crate::events::AdminOutcome;

use super::auth_plugin::Kadm5AuthConfig;
use super::codes::{
    API_V2, CHPASS_PRINCIPAL, CHPASS_PRINCIPAL3, CHRAND_PRINCIPAL, CHRAND_PRINCIPAL3, CREATE_ALIAS,
    CREATE_POLICY, CREATE_PRINCIPAL, CREATE_PRINCIPAL3, DELETE_POLICY, DELETE_PRINCIPAL, EINVAL,
    EXTRACT_KEYS, GET_POLICY, GET_POLS, GET_PRINCIPAL, GET_PRINCS, GET_PRIVS, GET_STRINGS, INIT,
    IPROP_FULL_RESYNC, IPROP_FULL_RESYNC_EXT, IPROP_GET_UPDATES, KADM5_ALIAS_REALM,
    KADM5_ATTRIBUTES, KADM5_AUTH_ADD, KADM5_AUTH_CHANGEPW, KADM5_AUTH_DELETE, KADM5_AUTH_EXTRACT,
    KADM5_AUTH_GET, KADM5_AUTH_INITIAL, KADM5_AUTH_INSUFFICIENT, KADM5_AUTH_LIST,
    KADM5_AUTH_MODIFY, KADM5_AUTH_SETKEY, KADM5_BAD_KEYSALTS, KADM5_BAD_SERVER_PARAMS,
    KADM5_BAD_TL_TYPE, KADM5_DUP, KADM5_FAIL_AUTH_COUNT, KADM5_FAILURE, KADM5_KEY_DATA, KADM5_KVNO,
    KADM5_MAX_LIFE, KADM5_MAX_RLIFE, KADM5_PASS_Q_CLASS, KADM5_PASS_Q_DICT, KADM5_PASS_Q_TOOSHORT,
    KADM5_PASS_REUSE, KADM5_PASS_TOOSOON, KADM5_POLICY, KADM5_POLICY_ALLOWED_KEYSALTS,
    KADM5_POLICY_CLR, KADM5_PRINC_EXPIRE_TIME, KADM5_PROTECT_PRINCIPAL, KADM5_PW_EXPIRATION,
    KADM5_PW_MAX_LIFE, KADM5_PW_MIN_LIFE, KADM5_SETKEY_BAD_KVNO, KADM5_SETKEY_DUP_ENCTYPES,
    KADM5_SETKEY3_ETYPE_MISMATCH, KADM5_TL_DATA, KADM5_UNK_POLICY, KADM5_UNK_PRINC,
    KADM5_XDR_FAILURE, KEY_DATA_ERRORS, KRB5_KDB_ACCESS_ERROR, KRB5_KDB_ALIAS_UNSUPPORTED,
    KRB5_KDB_BAD_SALTTYPE, KRB5_KDB_CANTLOCK_DB, KRB5_KDB_CONSTRAINT_VIOLATION,
    KRB5_KDB_DBNOTINITED, KRB5_KDB_INUSE, MODIFY_POLICY, MODIFY_PRINCIPAL, OSA_ADB_DUP,
    OSA_ADB_NOENT, PURGEKEYS, RENAME_PRINCIPAL, SET_STRING, SETKEY_PRINCIPAL, SETKEY_PRINCIPAL3,
    SETKEY_PRINCIPAL4,
};
use super::glob::{glob_pattern_ok, policies_matching, principals_matching};
use super::iprop::dispatch_iprop;
use super::log::{Caller, clear_prefetch, prefetch_failed};
use super::policy::{
    apply_policy_floors, encode_policy, encode_pols, merge_policy, parse_gpols, parse_policy_arg,
    parse_policy_name, policy_floor_err, policy_mask_err, policy_name_err,
    validate_allowed_keysalts,
};
use super::principal::{
    ChpassArgs, SetkeyArgs, clamp_self_keepold, create_princ_mask_err, db_args_code, encode_chrand,
    encode_extract_keys, encode_gprinc, encode_gprincs, encode_gstrings,
    impose_request_restrictions, modify_princ_mask_err, parse_alias, parse_chpass, parse_chrand,
    parse_create, parse_extract, parse_get, parse_gprincs, parse_gstrings, parse_ks, parse_modify,
    parse_one_princ, parse_purgekeys, parse_rename, parse_setkey, parse_sstring,
};
use super::rpc::RpcCtx;
use super::xdr::XdrW;
use crate::Error;

pub(super) fn kadm5_or_iprop(
    ctx: RpcCtx<'_>,
    who: &Caller<'_>,
    proc: u32,
    args: &[u8],
    initial: bool,
    changepw: bool,
    iprop: bool,
) -> Result<Vec<u8>, Error> {
    let RpcCtx {
        store,
        authcfg,
        iprop_resync,
        ..
    } = ctx;
    crate::events::take_refused();
    if proc == 0 {
        return Ok(Vec::new());
    }
    if iprop {
        if !matches!(
            proc,
            IPROP_GET_UPDATES | IPROP_FULL_RESYNC | IPROP_FULL_RESYNC_EXT
        ) {
            return Err(Error::ProcUnavail);
        }
        return dispatch_iprop(store, authcfg, iprop_resync, who, proc, args);
    }
    let ticket = (initial, changepw, who.peer.as_ref());
    dispatch_kadm5_ticket(store, authcfg, who.client, proc, args, ticket)
}

fn write_store(
    store: &SharedStore,
    proc: u32,
    api: u32,
) -> Result<std::sync::RwLockWriteGuard<'_, krb5_kdc::PrincipalStore>, Vec<u8>> {
    let mut g = store
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Err(e) = g.reload_if_stale() {
        return Err(generic_ret(api, store_code(proc, &e)));
    }
    Ok(g)
}

fn read_store(
    store: &SharedStore,
    proc: u32,
    api: u32,
) -> Result<std::sync::RwLockReadGuard<'_, krb5_kdc::PrincipalStore>, Vec<u8>> {
    let (g, read) = krb5_kdc::read_fresh(store);
    read.map_err(|e| generic_ret(api, store_code(proc, &e)))?;
    Ok(g)
}

type Declared = (WriteIntent, Option<HostPrepared>);

struct Who<'a> {
    store: &'a SharedStore,
    actor: &'a str,
    initial: bool,
    changepw: bool,
    peer: Option<&'a HostAddress>,
}

impl Who<'_> {
    /// Outside the store's lock: the host's `prepare`, and the intent its commit carries.
    fn declare(
        &self,
        proc: u32,
        api: u32,
        operation: Operation,
        target: Option<(&PrincipalName, &str)>,
        requested: Vec<String>,
        fill: impl FnOnce(&mut WriteIntent),
    ) -> Result<Declared, Vec<u8>> {
        krb5_kdc::declare_shared(self.store, target, |peek| {
            let mut intent = WriteIntent::new(
                operation,
                HostCaller::Kadmind {
                    client: self.actor.to_owned(),
                    initial: self.initial,
                    changepw_service: self.changepw,
                    self_service: peek.is_some_and(|p| is_self_id(self.actor, &p.id)),
                },
            );
            intent.requested = requested;
            intent.peer = self.peer.cloned();
            fill(&mut intent);
            intent
        })
        .map_err(|e| generic_ret(api, store_code(proc, &e)))
    }

    /// The checks could not run before the lock: no `prepare`; the commit still decides.
    fn unprepared(
        &self,
        operation: Operation,
        (name, realm): (&PrincipalName, &str),
        fill: impl FnOnce(&mut WriteIntent),
    ) -> Declared {
        let mut intent = WriteIntent::new(
            operation,
            HostCaller::Kadmind {
                client: self.actor.to_owned(),
                initial: self.initial,
                changepw_service: self.changepw,
                self_service: is_self(self.actor, name, realm),
            },
        );
        intent.requested = vec![named(name, realm)];
        intent.peer = self.peer.cloned();
        fill(&mut intent);
        (intent, None)
    }
}

/// MIT's types below 256, and kerber-rust's own (stricter: MIT has none).
fn reserved_tl(ty: i32) -> bool {
    ty < 256 || krb5_kdc::tl_kerber_private(ty)
}

fn named(name: &PrincipalName, realm: &str) -> String {
    name.unparse_with_realm_lossy(realm)
}

/// Refused or failed: database unchanged.
// MIT: `kdb_put_entry` (lib/kadm5/srv/server_kdb.c:364-405)
fn commit<T>(
    g: &mut krb5_kdc::PrincipalStore,
    proc: u32,
    api: u32,
    (intent, mut prepared): Declared,
    f: impl FnOnce(&mut krb5_kdc::PrincipalStore) -> Result<T, krb5_kdc::Error>,
) -> Result<T, Vec<u8>> {
    commit_kept(g, proc, api, intent, &mut prepared, f)
}

fn commit_kept<T>(
    g: &mut krb5_kdc::PrincipalStore,
    proc: u32,
    api: u32,
    intent: WriteIntent,
    prepared: &mut Option<HostPrepared>,
    f: impl FnOnce(&mut krb5_kdc::PrincipalStore) -> Result<T, krb5_kdc::Error>,
) -> Result<T, Vec<u8>> {
    match g.change_as_kept(intent, prepared, f) {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(generic_ret(api, inner_code(proc, e))),
        Err(e) => Err(generic_ret(api, store_code(proc, &e))),
    }
}

fn done(changed: Result<(), Vec<u8>>, api: u32) -> Vec<u8> {
    changed.map_or_else(|rep| rep, |()| generic_ret(api, 0))
}

// MIT: `stub_setup` (kadmin/server/server_stubs.c:296-301)
fn xdr_refused(p: &krb5_kdc::Principal, api: u32) -> Option<Vec<u8>> {
    p.check_kadm_data()
        .is_err()
        .then(|| generic_ret(api, KADM5_XDR_FAILURE))
}

// MIT: `stub_setup` (kadmin/server/server_stubs.c:296-301)
fn prefetch<'g>(
    g: &'g krb5_kdc::PrincipalStore,
    name: &PrincipalName,
    req: &str,
    api: u32,
) -> Result<&'g krb5_kdc::Principal, Vec<u8>> {
    let Some(p) = g.get_in_realm(name, req) else {
        return Err(prefetch_failed(generic_ret(api, KADM5_UNK_PRINC)));
    };
    xdr_refused(p, api).map_or(Ok(p), |rep| Err(prefetch_failed(rep)))
}

/// The target's own name: MIT's stubs pass `rec.principal`, so a hook never sees an alias.
type Canon = (PrincipalName, String);

fn canon(p: &krb5_kdc::Principal) -> Canon {
    (p.name.clone(), p.realm.clone())
}

// MIT: `kadm5_create_principal_3` (lib/kadm5/srv/svr_principal.c:338-347)
fn dup_code(p: &krb5_kdc::Principal) -> u32 {
    if p.check_kadm_data().is_ok() {
        KADM5_DUP
    } else {
        KADM5_XDR_FAILURE
    }
}

fn commit_policy(
    g: &mut krb5_kdc::PrincipalStore,
    proc: u32,
    api: u32,
    (intent, prepared): Declared,
    f: impl FnOnce(&mut krb5_kdc::PrincipalStore) -> Result<Result<(), u32>, krb5_kdc::Error>,
) -> Vec<u8> {
    match g.change_as(intent, prepared, f) {
        Ok(Ok(Ok(()))) => generic_ret(api, 0),
        Ok(Ok(Err(code))) => generic_ret(api, code),
        Ok(Err(e)) => generic_ret(api, inner_code(proc, e)),
        Err(e) => generic_ret(api, store_code(proc, &e)),
    }
}

fn inner_code(proc: u32, e: krb5_kdc::Error) -> u32 {
    match e {
        krb5_kdc::Error::Host(_) | krb5_kdc::Error::Record(_) => store_code(proc, &e),
        e => kadm5_code(proc, &Error::from(e)),
    }
}

pub(super) fn store_code(proc: u32, e: &krb5_kdc::Error) -> u32 {
    let errno = |n: nix::errno::Errno| u32::try_from(n as i32).unwrap_or(KADM5_FAILURE);
    match e {
        krb5_kdc::Error::Db { text, .. }
            if *text == krb5_kdc::DbLockError::CantLock.to_string() =>
        {
            KRB5_KDB_CANTLOCK_DB
        }
        krb5_kdc::Error::Db { text, .. } if text == krb5_kdc::XDR_FAILURE => KADM5_XDR_FAILURE,
        // MIT: `translate_ldap_error` (plugins/kdb/ldap/libkdb_ldap/ldap_err.c:131-150)
        krb5_kdc::Error::Host(krb5_kdc::host::KerberosStoreError::Refused(_)) => {
            crate::events::mark_refused(AdminOutcome::HostRefused);
            KRB5_KDB_CONSTRAINT_VIOLATION
        }
        krb5_kdc::Error::Host(krb5_kdc::host::KerberosStoreError::Denied(d)) => {
            crate::events::mark_refused(AdminOutcome::HostRefused);
            d.kadm5_code
        }
        krb5_kdc::Error::Host(krb5_kdc::host::KerberosStoreError::Failed(_))
        | krb5_kdc::Error::Record(_) => KRB5_KDB_ACCESS_ERROR,
        krb5_kdc::Error::Host(krb5_kdc::host::KerberosStoreError::NotReady(_)) => {
            KRB5_KDB_DBNOTINITED
        }
        krb5_kdc::Error::Db { kind, .. } => match kind {
            std::io::ErrorKind::PermissionDenied => errno(nix::errno::Errno::EACCES),
            std::io::ErrorKind::ReadOnlyFilesystem => errno(nix::errno::Errno::EROFS),
            std::io::ErrorKind::NotFound => errno(nix::errno::Errno::ENOENT),
            std::io::ErrorKind::StorageFull => errno(nix::errno::Errno::ENOSPC),
            _ => KADM5_FAILURE,
        },
        other => kadm5_code(proc, &Error::from(other.clone())),
    }
}

fn acl_id(name: &PrincipalName, realm: &str) -> Option<String> {
    name.try_unparse_with_realm(realm)
}

fn parse_actor(actor: &str) -> Option<(PrincipalName, String)> {
    krb5_types::principal_from_unparsed(actor, "").ok()
}

fn is_self(actor: &str, name: &PrincipalName, realm: &str) -> bool {
    let Some((actor_name, arealm)) = parse_actor(actor) else {
        return false;
    };
    krb5_types::principal_compare(name, realm, &actor_name, &arealm)
}

fn changepw_not_self(changepw: bool, actor: &str, name: &PrincipalName, realm: &str) -> bool {
    changepw && !is_self(actor, name, realm)
}

fn is_self_id(actor: &str, cid: &str) -> bool {
    parse_actor(cid).is_some_and(|(n, r)| is_self(actor, &n, &r))
}

fn req_realm(prealm: &str, default: &str) -> String {
    if prealm.is_empty() {
        default.to_owned()
    } else {
        prealm.to_owned()
    }
}

// MIT: `xdr_krb5_principal` (lib/kadm5/kadm_rpc_xdr.c:1089-1095)
pub(super) fn default_realm(store: &SharedStore) -> String {
    let g = store
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    g.policy
        .default_realm
        .clone()
        .unwrap_or_else(|| g.realm().to_owned())
}

#[cfg(all(test, feature = "test-hooks"))]
pub(super) fn dispatch_kadm5(
    store: &SharedStore,
    acl: &krb5_kdc::Acl,
    actor: &str,
    proc: u32,
    args: &[u8],
) -> Result<Vec<u8>, Error> {
    let authcfg = Kadm5AuthConfig::from_acl(acl.clone());
    dispatch_kadm5_ticket(store, &authcfg, actor, proc, args, (true, false, None))
}

// MIT: `modify_principal_2_svc` (server_stubs.c:630-644)
/// Denial: AUTH_MODIFY, before the write.
pub(super) fn dispatch_kadm5_ticket(
    store: &SharedStore,
    authcfg: &Kadm5AuthConfig,
    actor: &str,
    proc: u32,
    args: &[u8],
    (initial, changepw, peer): (bool, bool, Option<&HostAddress>),
) -> Result<Vec<u8>, Error> {
    clear_prefetch();
    let defrealm = default_realm(store);
    let stack = authcfg.stack();
    let who = Who {
        store,
        actor,
        initial,
        changepw,
        peer,
    };
    match proc {
        INIT => Ok(generic_ret(API_V2, 0)),
        GET_PRIVS => {
            let mut w = XdrW::default();
            w.u32(API_V2);
            w.u32(0);
            w.u32(!0);
            Ok(w.b)
        }
        GET_PRINCIPAL => {
            let (name, prealm, mask) = parse_get(args)?;
            let req = req_realm(&prealm, &defrealm);
            let g = match read_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let p = match prefetch(&g, &name, &req, API_V2) {
                Ok(p) => p,
                Err(rep) => return Ok(rep),
            };
            if changepw_not_self(changepw, actor, &name, &req) || !stack.getprinc(actor, &p.id()) {
                return Ok(refused(API_V2, KADM5_AUTH_GET));
            }
            tracing::debug!(
                event = krb5_log::events::ADMIN,
                component = "krb5-admin",
                outcome = "ok",
                detail = "getprinc",
                principal = p.id(),
            );
            let mut p = p.clone();
            g.merge_lockout(&mut p);
            Ok(encode_gprinc(&p, mask))
        }
        GET_PRINCS => {
            if changepw || !stack.listprincs(actor) {
                return Ok(refused(API_V2, KADM5_AUTH_LIST));
            }
            let expr = parse_gprincs(args)?;
            let g = match read_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            let glob = expr.as_deref().unwrap_or("*");
            if !glob_pattern_ok(glob) {
                return Ok(generic_ret(API_V2, EINVAL));
            }
            Ok(encode_gprincs(&principals_matching(&g, Some(glob))))
        }
        DELETE_PRINCIPAL => {
            let (name, prealm) = parse_one_princ(args)?;
            let req = req_realm(&prealm, &defrealm);
            if changepw || !acl_id(&name, &req).is_some_and(|t| stack.delprinc(actor, &t)) {
                return Ok(refused(API_V2, KADM5_AUTH_DELETE));
            }
            let declared = match who.declare(
                proc,
                API_V2,
                Operation::Delete,
                Some((&name, &req)),
                vec![named(&name, &req)],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(rep),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            // MIT: `check_lockdown_by_princ` (kadmin/server/server_stubs.c:551-562)
            if let Some(rep) = g
                .get_in_realm(&name, &req)
                .and_then(|p| xdr_refused(p, API_V2))
            {
                return Ok(rep);
            }
            if g.get_in_realm(&name, &req)
                .is_some_and(|p| p.attributes & KDB_LOCKDOWN_KEYS != 0)
            {
                return Ok(refused(API_V2, KADM5_AUTH_DELETE));
            }
            // MIT: `delete_principal_2_svc` (kadmin/server/server_stubs.c:586-595)
            if g.get_in_realm(&name, &req).is_none() {
                return Ok(generic_ret(API_V2, KADM5_UNK_PRINC));
            }
            let changed = commit(&mut g, proc, API_V2, declared, |s| s.remove_in(&name, &req));
            Ok(done(changed, API_V2))
        }
        MODIFY_PRINCIPAL => {
            let (name, prealm, mask, fields) = parse_modify(args)?;
            let req = req_realm(&prealm, &defrealm);
            // MIT: `modify_principal_2_svc` (kadmin/server/server_stubs.c)
            let checks = |g: &krb5_kdc::PrincipalStore| -> Result<_, Vec<u8>> {
                let p = prefetch(g, &name, &req, API_V2)?;
                let (cid, target) = (p.id(), canon(p));
                let (authorized, rss) = stack.modprinc(actor, &cid);
                if changepw || !authorized {
                    return Err(refused(API_V2, KADM5_AUTH_MODIFY));
                }
                // MIT: `auth_restrict` (kadmin/server/auth.c:267-304)
                let (mask, fields) = impose_request_restrictions(&rss, mask, fields.clone());
                if mask & KADM5_ATTRIBUTES != 0
                    && fields.attributes & KDB_LOCKDOWN_KEYS == 0
                    && g.get_in_realm(&name, &req)
                        .is_some_and(|p| p.attributes & KDB_LOCKDOWN_KEYS != 0)
                {
                    return Err(refused(API_V2, KADM5_AUTH_MODIFY));
                }
                if let Some(code) = modify_princ_mask_err(mask, fields.policy.as_deref()) {
                    return Err(generic_ret(API_V2, code));
                }
                if mask & KADM5_TL_DATA != 0 && fields.tl_data.iter().any(|t| reserved_tl(t.ty)) {
                    return Err(generic_ret(API_V2, KADM5_BAD_TL_TYPE));
                }
                if mask & KADM5_FAIL_AUTH_COUNT != 0 && fields.fail_auth_count != 0 {
                    return Err(generic_ret(API_V2, KADM5_BAD_SERVER_PARAMS));
                }
                if mask & KADM5_TL_DATA != 0 && db_args_code(&fields.tl_data).is_some() {
                    return Err(generic_ret(API_V2, EINVAL));
                }
                Ok((mask, fields, target))
            };
            let restricted = match read_store(store, proc, API_V2) {
                Ok(g) => match checks(&g) {
                    Ok((mask, _, _)) => mask,
                    Err(rep) => return Ok(rep),
                },
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let mut declared = match who.declare(
                proc,
                API_V2,
                Operation::Modify,
                Some((&name, &req)),
                vec![named(&name, &req)],
                |i| i.client_mask = Some(restricted),
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let (mask, fields, (tname, trealm)) = match checks(&g) {
                Ok(v) => v,
                Err(rep) => return Ok(rep),
            };
            let attributes = (mask & KADM5_ATTRIBUTES != 0).then_some(fields.attributes);
            let max_life = (mask & KADM5_MAX_LIFE != 0).then_some(u64::from(fields.max_life));
            let max_renewable_life =
                (mask & KADM5_MAX_RLIFE != 0).then_some(u64::from(fields.max_rlife));
            let expiration = (mask & KADM5_PRINC_EXPIRE_TIME != 0).then_some(fields.expire);
            let pw_expire = (mask & KADM5_PW_EXPIRATION != 0).then_some(fields.pw_expire);
            let clear_policy = mask & KADM5_POLICY_CLR != 0;
            let policy = if clear_policy {
                None
            } else if mask & KADM5_POLICY != 0 {
                fields.policy
            } else {
                None
            };
            let modify = krb5_kdc::ModifyPrincipal {
                mask,
                fields: krb5_kdc::AdminFields {
                    attributes,
                    max_life,
                    expiration,
                    pw_expire,
                    policy,
                    clear_policy,
                    max_renewable_life,
                },
                kvno: (mask & KADM5_KVNO != 0).then_some(fields.kvno),
                tl_data: if mask & KADM5_TL_DATA != 0 {
                    fields.tl_data
                } else {
                    Vec::new()
                },
                zero_fail_count: mask & KADM5_FAIL_AUTH_COUNT != 0,
            };
            declared.0.client_mask = Some(mask);
            let changed = commit(&mut g, proc, API_V2, declared, |s| {
                s.modify_principal_in(&tname, &trealm, modify, actor)
            });
            Ok(done(changed, API_V2))
        }
        CREATE_PRINCIPAL | CREATE_PRINCIPAL3 => {
            let mut c = match parse_ks(parse_create(args, proc == CREATE_PRINCIPAL3)) {
                Ok(c) => c,
                Err(rep) => return rep,
            };
            let req = req_realm(&c.prealm, &defrealm);
            // MIT: `create_principal_2_svc` (kadmin/server/server_stubs.c)
            let (authorized, rss) = acl_id(&c.name, &req)
                .map_or((false, Vec::new()), |tid| stack.addprinc(actor, &tid));
            if changepw || !authorized {
                return Ok(refused(API_V2, KADM5_AUTH_ADD));
            }
            for rs in &rss {
                rs.impose(&mut c.ent, krb5_types::unix_now());
            }
            if let Some(code) =
                create_princ_mask_err(c.ent.mask, c.ent.policy.as_deref(), c.n_key_data)
            {
                return Ok(generic_ret(API_V2, code));
            }
            if c.ent.mask & KADM5_TL_DATA != 0 && c.tl_data.iter().any(|t| reserved_tl(t.ty)) {
                return Ok(generic_ret(API_V2, KADM5_BAD_TL_TYPE));
            }
            if c.ent.mask & KADM5_TL_DATA != 0 && db_args_code(&c.tl_data).is_some() {
                return Ok(generic_ret(API_V2, EINVAL));
            }
            let refused =
                |e: krb5_kdc::Error| generic_ret(API_V2, kadm5_code(proc, &Error::from(e)));
            let planned = match c.pass.as_deref() {
                Some(pass) => {
                    let (g, read) = krb5_kdc::read_fresh(store);
                    match read {
                        Err(_) => None,
                        Ok(()) if let Some(p) = g.get_in_realm(&c.name, &req) => {
                            return Ok(generic_ret(API_V2, dup_code(p)));
                        }
                        Ok(()) => {
                            match g.plan_create_password(&c.name, &req, pass, &c.ks, &c.ent) {
                                Ok(plan) => Some(plan),
                                Err(e) => return Ok(refused(e)),
                            }
                        }
                    }
                }
                None => None,
            };
            let prepared = match planned.map(krb5_kdc::CreatePlan::derive) {
                None => None,
                Some(Ok(p)) => Some(p),
                Some(Err(e)) => return Ok(refused(e)),
            };
            let (intent, token) = match who.declare(
                proc,
                API_V2,
                Operation::Create,
                Some((&c.name, &req)),
                vec![named(&c.name, &req)],
                |i| {
                    i.client_mask = Some(c.ent.mask);
                    i.keysalts.clone_from(&c.ks);
                    i.password.clone_from(&c.pass);
                },
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(rep),
            };
            let mut token = token;
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            if let Some(p) = g.get_in_realm(&c.name, &req) {
                return Ok(generic_ret(API_V2, dup_code(p)));
            }
            if let Some(p) = prepared {
                let created = commit_kept(&mut g, proc, API_V2, intent.clone(), &mut token, |s| {
                    if !s.create_prepared(p, actor)? {
                        return Ok(false);
                    }
                    if c.ent.mask & KADM5_TL_DATA != 0 {
                        s.merge_tl_data_in(&c.name, &req, &c.tl_data, actor)?;
                    }
                    Ok(true)
                });
                match created {
                    Ok(true) => return Ok(generic_ret(API_V2, 0)),
                    Ok(false) => {}
                    Err(rep) => return Ok(rep),
                }
                if let Some(p) = g.get_in_realm(&c.name, &req) {
                    return Ok(generic_ret(API_V2, dup_code(p)));
                }
            }
            let declared = (intent, token);
            let changed = commit(&mut g, proc, API_V2, declared, |s| {
                s.create_principal_3_in(
                    &c.name,
                    &req,
                    match c.pass.as_deref() {
                        Some(p) => krb5_kdc::CreateKeys::Password(p),
                        // MIT: `kadm5_create_principal_3` (lib/kadm5/srv/svr_principal.c:456-458)
                        None if c.ent.mask & KADM5_KEY_DATA != 0 => {
                            krb5_kdc::CreateKeys::Explicit(&[])
                        }
                        None => krb5_kdc::CreateKeys::Random,
                    },
                    &c.ks,
                    &c.ent,
                    actor,
                )?;
                if c.ent.mask & KADM5_TL_DATA != 0 {
                    s.merge_tl_data_in(&c.name, &req, &c.tl_data, actor)?;
                }
                Ok(())
            });
            Ok(done(changed, API_V2))
        }
        RENAME_PRINCIPAL => {
            let (old, old_realm, new, new_realm) = parse_rename(args)?;
            let old_req = req_realm(&old_realm, &defrealm);
            let new_req = req_realm(&new_realm, &defrealm);
            // MIT: `rename_principal_2_svc` (server_stubs.c:700-712)
            // ACL (AUTH_INSUFFICIENT), then lockdown.
            // MIT: `acl_renprinc` (auth_acl.c:638-648)
            // ACL: delete on src, add on dest, no restrictions.
            let ids = acl_id(&old, &old_req).zip(acl_id(&new, &new_req));
            if changepw || !ids.is_some_and(|(o, n)| stack.renprinc(actor, &o, &n)) {
                return Ok(refused(API_V2, KADM5_AUTH_INSUFFICIENT));
            }
            let declared = match who.declare(
                proc,
                API_V2,
                Operation::Rename,
                Some((&old, &old_req)),
                vec![named(&old, &old_req), named(&new, &new_req)],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            // MIT: `check_lockdown_by_princ` (kadmin/server/server_stubs.c:551-562)
            let src = match prefetch(&g, &old, &old_req, API_V2) {
                Ok(p) => p,
                Err(rep) => return Ok(rep),
            };
            if src.attributes & KDB_LOCKDOWN_KEYS != 0 {
                return Ok(refused(API_V2, KADM5_AUTH_DELETE));
            }
            if g.get_in_realm(&new, &new_req)
                .is_some_and(|t| t.check_kadm_data().is_ok())
            {
                return Ok(generic_ret(API_V2, KADM5_DUP));
            }
            let changed = commit(&mut g, proc, API_V2, declared, |s| {
                s.rename_unchecked(&old, &old_req, &new, &new_req, actor)
            });
            Ok(done(changed, API_V2))
        }
        CHPASS_PRINCIPAL | CHPASS_PRINCIPAL3 => {
            let ChpassArgs {
                name,
                prealm,
                pass,
                keepold,
                ks,
            } = match parse_ks(parse_chpass(args, proc == CHPASS_PRINCIPAL3)) {
                Ok(v) => v,
                Err(rep) => return rep,
            };
            let req = req_realm(&prealm, &defrealm);
            // MIT: `chpass_principal_2_svc` (kadmin/server/server_stubs.c)
            let checks = |g: &krb5_kdc::PrincipalStore| -> Result<(u32, Canon), Vec<u8>> {
                let p = prefetch(g, &name, &req, API_V2)?;
                let (cid, lockdown) = (p.id(), p.attributes & KDB_LOCKDOWN_KEYS != 0);
                let target = canon(p);
                if lockdown {
                    return Err(refused(API_V2, KADM5_AUTH_CHANGEPW));
                }
                let self_change = is_self_id(actor, &cid);
                if (changepw && !self_change) || !stack.cpw(actor, &cid) {
                    return Err(refused(API_V2, KADM5_AUTH_CHANGEPW));
                }
                if self_change && !initial {
                    return Err(refused(API_V2, KADM5_AUTH_INITIAL));
                }
                if self_change && let Err(e) = g.check_min_life_in(&name, &req) {
                    return Err(generic_ret(API_V2, kadm5_code(proc, &Error::from(e))));
                }
                Ok((clamp_self_keepold(self_change, keepold), target))
            };
            let refused =
                |e: krb5_kdc::Error| generic_ret(API_V2, kadm5_code(proc, &Error::from(e)));
            let mut prefetched = false;
            let planned = {
                let (g, read) = krb5_kdc::read_fresh(store);
                if read.is_ok() {
                    let (n, (tname, trealm)) = match checks(&g) {
                        Ok(v) => v,
                        Err(rep) => return Ok(rep),
                    };
                    prefetched = true;
                    match g.plan_password(&tname, &trealm, &pass, &ks) {
                        Ok(plan) => plan.map(|plan| (n, plan)),
                        Err(e) => return Ok(refused(e)),
                    }
                } else {
                    None
                }
            };
            let prepared = match planned.map(|(n, plan)| plan.derive().map(|p| (n, p))) {
                None => None,
                Some(Ok(v)) => Some(v),
                Some(Err(e)) => return Ok(refused(e)),
            };
            let fill = |i: &mut WriteIntent| {
                i.keepold = Some(u32::from(keepold));
                i.keysalts.clone_from(&ks);
                i.password = Some(pass.clone());
            };
            let (intent, token) = if prefetched {
                match who.declare(
                    proc,
                    API_V2,
                    Operation::ChangePassword,
                    Some((&name, &req)),
                    vec![named(&name, &req)],
                    fill,
                ) {
                    Ok(d) => d,
                    Err(rep) => return Ok(rep),
                }
            } else {
                who.unprepared(Operation::ChangePassword, (&name, &req), fill)
            };
            let mut token = token;
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) if prefetched => return Ok(rep),
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            if let Some((n, p)) = prepared {
                match commit_kept(&mut g, proc, API_V2, intent.clone(), &mut token, |s| {
                    s.apply_password(p, n, actor)
                }) {
                    Ok(true) => return Ok(generic_ret(API_V2, 0)),
                    Ok(false) => {}
                    Err(rep) => return Ok(rep),
                }
            }
            let (n, (tname, trealm)) = match checks(&g) {
                Ok(v) => v,
                Err(rep) => return Ok(rep),
            };
            let declared = (intent, token);
            let changed = commit(&mut g, proc, API_V2, declared, |s| {
                s.set_password_etypes_keepold_n_in(&tname, &trealm, &pass, n, actor, &ks)
            });
            Ok(done(changed, API_V2))
        }
        CREATE_POLICY => {
            let (api, mut pol, mask) = parse_policy_arg(args)?;
            if changepw || !stack.addpol(actor, &pol.name) {
                return Ok(refused(api, KADM5_AUTH_ADD));
            }
            if let Some(code) = policy_mask_err(mask, true) {
                return Ok(generic_ret(api, code));
            }
            if mask & KADM5_POLICY_ALLOWED_KEYSALTS != 0
                && let Some(code) = validate_allowed_keysalts(pol.allowed_keysalts.as_deref())
            {
                return Ok(generic_ret(api, code));
            }
            let declared = match who.declare(
                proc,
                api,
                Operation::CreatePolicy,
                None,
                vec![pol.name.clone()],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(rep),
            };
            let mut g = match write_store(store, proc, api) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            if g.policies().contains_key(&pol.name) {
                return Ok(generic_ret(api, KADM5_DUP));
            }
            if let Some(code) = policy_name_err(&pol.name) {
                return Ok(generic_ret(api, code));
            }
            if mask & KADM5_PW_MAX_LIFE == 0 {
                pol.pw_max_life = 0;
            }
            if mask & KADM5_PW_MIN_LIFE == 0 {
                pol.pw_min_life = 0;
            }
            if mask & KADM5_POLICY_ALLOWED_KEYSALTS == 0 {
                pol.allowed_keysalts = None;
            }
            if let Some(code) = policy_floor_err(&pol, mask) {
                return Ok(generic_ret(api, code));
            }
            apply_policy_floors(&mut pol, mask);
            // MIT: `osa_adb_create_policy` (plugins/kdb/db2/adb_policy.c:59-72)
            Ok(commit_policy(&mut g, proc, api, declared, |s| {
                if s.policies().contains_key(&pol.name) {
                    return Ok(Err(OSA_ADB_DUP));
                }
                s.put_policy(pol).map(Ok)
            }))
        }
        DELETE_POLICY => {
            let (api, name) = parse_policy_name(args)?;
            if changepw || !stack.delpol(actor, &name) {
                return Ok(refused(api, KADM5_AUTH_DELETE));
            }
            let declared = match who.declare(
                proc,
                api,
                Operation::DeletePolicy,
                None,
                vec![name.clone()],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(rep),
            };
            let mut g = match write_store(store, proc, api) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            // MIT: `kadm5_delete_policy` (lib/kadm5/srv/svr_policy.c:197-199)
            if !g.policies().contains_key(&name) {
                return Ok(generic_ret(api, KADM5_UNK_POLICY));
            }
            // MIT: `osa_adb_destroy_policy` (plugins/kdb/db2/adb_policy.c:132-145)
            Ok(commit_policy(&mut g, proc, api, declared, |s| {
                match s.delete_policy(&name) {
                    Ok(()) => Ok(Ok(())),
                    Err(krb5_kdc::Error::NotFound) => Ok(Err(OSA_ADB_NOENT)),
                    Err(e) => Err(e),
                }
            }))
        }
        MODIFY_POLICY => {
            let (api, rec, mask) = parse_policy_arg(args)?;
            if changepw || !stack.modpol(actor, &rec.name) {
                return Ok(refused(api, KADM5_AUTH_MODIFY));
            }
            if let Some(code) = policy_name_err(&rec.name) {
                return Ok(generic_ret(api, code));
            }
            if let Some(code) = policy_mask_err(mask, false) {
                return Ok(generic_ret(api, code));
            }
            if mask & KADM5_POLICY_ALLOWED_KEYSALTS != 0
                && let Some(code) = validate_allowed_keysalts(rec.allowed_keysalts.as_deref())
            {
                return Ok(generic_ret(api, code));
            }
            let declared = match who.declare(
                proc,
                api,
                Operation::ModifyPolicy,
                None,
                vec![rec.name.clone()],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(rep),
            };
            let mut g = match write_store(store, proc, api) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            let Some(existing) = g.policies().get(&rec.name).cloned() else {
                return Ok(generic_ret(api, KADM5_UNK_POLICY));
            };
            let merged = merge_policy(existing, &rec, mask);
            if let Some(code) = policy_floor_err(&merged, mask) {
                return Ok(generic_ret(api, code));
            }
            // MIT: `osa_adb_put_policy` (plugins/kdb/db2/adb_policy.c:263-276)
            Ok(commit_policy(&mut g, proc, api, declared, |s| {
                if !s.policies().contains_key(&merged.name) {
                    return Ok(Err(OSA_ADB_NOENT));
                }
                s.put_policy(merged).map(Ok)
            }))
        }
        GET_POLICY => {
            let (api, name) = parse_policy_name(args)?;
            let g = match read_store(store, proc, api) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            // Own policy: caller's realm.
            // MIT: `get_policy_2_svc` (kadmin/server/server_stubs.c)
            let own_pol = parse_actor(actor)
                .and_then(|(n, r)| g.get_in_realm(&n, &r).and_then(|p| p.pw_policy.clone()));
            if (changepw && own_pol.as_deref() != Some(name.as_str()))
                || !stack.getpol(actor, &name, own_pol.as_deref())
            {
                return Ok(refused(api, KADM5_AUTH_GET));
            }
            match g.policies().get(&name) {
                Some(p) => Ok(encode_policy(api, p)),
                None => Ok(generic_ret(api, KADM5_UNK_POLICY)),
            }
        }
        GET_POLS => {
            let (api, expr) = parse_gpols(args);
            if changepw || !stack.listpols(actor) {
                return Ok(refused(api, KADM5_AUTH_LIST));
            }
            let g = match read_store(store, proc, api) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            let glob = expr.as_deref().unwrap_or("*");
            if !glob_pattern_ok(glob) {
                return Ok(generic_ret(api, EINVAL));
            }
            Ok(encode_pols(api, &policies_matching(&g, Some(glob))))
        }
        CHRAND_PRINCIPAL | CHRAND_PRINCIPAL3 => {
            let (name, prealm, keepold, ks) =
                match parse_ks(parse_chrand(args, proc == CHRAND_PRINCIPAL3)) {
                    Ok(v) => v,
                    Err(rep) => return rep,
                };
            let req = req_realm(&prealm, &defrealm);
            // MIT: `chrand_principal_2_svc` (kadmin/server/server_stubs.c)
            let checks = |g: &krb5_kdc::PrincipalStore| -> Result<(u32, Canon), Vec<u8>> {
                let p = prefetch(g, &name, &req, API_V2)?;
                let (cid, target) = (p.id(), canon(p));
                let self_change = is_self_id(actor, &cid);
                if (changepw && !self_change) || !stack.chrand(actor, &cid) {
                    return Err(refused(API_V2, KADM5_AUTH_CHANGEPW));
                }
                if self_change && !initial {
                    return Err(refused(API_V2, KADM5_AUTH_INITIAL));
                }
                if self_change && let Err(e) = g.check_min_life_in(&name, &req) {
                    return Err(generic_ret(API_V2, kadm5_code(proc, &Error::from(e))));
                }
                Ok((clamp_self_keepold(self_change, keepold), target))
            };
            match read_store(store, proc, API_V2) {
                Ok(g) => {
                    if let Err(rep) = checks(&g) {
                        return Ok(rep);
                    }
                }
                Err(rep) => return Ok(prefetch_failed(rep)),
            }
            let declared = match who.declare(
                proc,
                API_V2,
                Operation::Randkey,
                Some((&name, &req)),
                vec![named(&name, &req)],
                |i| {
                    i.keepold = Some(u32::from(keepold));
                    i.keysalts.clone_from(&ks);
                },
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let (n, (tname, trealm)) = match checks(&g) {
                Ok(v) => v,
                Err(rep) => return Ok(rep),
            };
            match commit(&mut g, proc, API_V2, declared, |s| {
                s.chrand_etypes_keepold_in(&tname, &trealm, &ks, n, actor)
            }) {
                Ok(keys) => {
                    let hide = g
                        .get_in_realm(&name, &req)
                        .is_some_and(|p| p.attributes & KDB_LOCKDOWN_KEYS != 0 || p.host_owned());
                    Ok(encode_chrand(if hide { &[] } else { &keys }))
                }
                Err(rep) => Ok(rep),
            }
        }
        EXTRACT_KEYS => {
            let (api, name, prealm, kvno) = parse_extract(args)?;
            let req = req_realm(&prealm, &defrealm);
            let g = match read_store(store, proc, api) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let p = match prefetch(&g, &name, &req, api) {
                Ok(p) => p,
                Err(rep) => return Ok(rep),
            };
            if changepw || !stack.extract(actor, &p.id()) {
                return Ok(refused(api, KADM5_AUTH_EXTRACT));
            }
            if p.attributes & KDB_LOCKDOWN_KEYS != 0 || p.host_owned() {
                return Ok(refused(api, KADM5_AUTH_EXTRACT));
            }
            tracing::debug!(
                event = krb5_log::events::ADMIN,
                component = "krb5-admin",
                outcome = "ok",
                detail = "extract",
                principal = p.id(),
            );
            Ok(encode_extract_keys(api, p, kvno))
        }
        PURGEKEYS => {
            let (api, name, prealm, keepkvno) = parse_purgekeys(args)?;
            let req = req_realm(&prealm, &defrealm);
            let checks = |g: &krb5_kdc::PrincipalStore| -> Result<(), Vec<u8>> {
                let cid = prefetch(g, &name, &req, api)?.id();
                if changepw || !stack.purgekeys(actor, &cid) {
                    return Err(refused(api, KADM5_AUTH_MODIFY));
                }
                Ok(())
            };
            match read_store(store, proc, API_V2) {
                Ok(g) => {
                    if let Err(rep) = checks(&g) {
                        return Ok(rep);
                    }
                }
                Err(rep) => return Ok(prefetch_failed(rep)),
            }
            let declared = match who.declare(
                proc,
                api,
                Operation::PurgeKeys,
                Some((&name, &req)),
                vec![named(&name, &req)],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            if let Err(rep) = checks(&g) {
                return Ok(rep);
            }
            match commit(&mut g, proc, api, declared, |s| {
                s.purgekeys_in(&name, &req, keepkvno, actor)
            }) {
                Ok(()) => {
                    tracing::debug!(
                        event = krb5_log::events::ADMIN,
                        component = "krb5-admin",
                        outcome = "ok",
                        detail = "purgekeys",
                    );
                    Ok(generic_ret(api, 0))
                }
                Err(rep) => Ok(rep),
            }
        }
        SETKEY_PRINCIPAL | SETKEY_PRINCIPAL3 | SETKEY_PRINCIPAL4 => {
            let SetkeyArgs {
                api,
                princ: name,
                prealm,
                mut keys,
                keepold,
                ks,
            } = parse_setkey(args, proc)?;
            let req = req_realm(&prealm, &defrealm);
            let checks = |g: &krb5_kdc::PrincipalStore| -> Result<(), Vec<u8>> {
                let target = prefetch(g, &name, &req, api)?;
                if target.attributes & KDB_LOCKDOWN_KEYS != 0 {
                    return Err(refused(api, KADM5_AUTH_SETKEY));
                }
                if changepw || !stack.setkey(actor, &target.id()) {
                    return Err(refused(api, KADM5_AUTH_SETKEY));
                }
                Ok(())
            };
            match read_store(store, proc, API_V2) {
                Ok(g) => {
                    if let Err(rep) = checks(&g) {
                        return Ok(rep);
                    }
                }
                Err(rep) => return Ok(prefetch_failed(rep)),
            }
            let declared = match who.declare(
                proc,
                api,
                Operation::SetKey,
                Some((&name, &req)),
                vec![named(&name, &req)],
                |i| i.keepold = Some(u32::from(keepold)),
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            if let Err(rep) = checks(&g) {
                return Ok(rep);
            }
            if !setkey3_tuples(&mut keys, &ks) {
                return Ok(generic_ret(api, KADM5_SETKEY3_ETYPE_MISMATCH));
            }
            let n = clamp_self_keepold(is_self(actor, &name, &req), keepold);
            let changed = commit(&mut g, proc, api, declared, |s| {
                s.set_keys_in(&name, &req, keys, n, actor)
            });
            Ok(done(changed, api))
        }
        GET_STRINGS => {
            let (api, name, prealm) = parse_gstrings(args)?;
            let req = req_realm(&prealm, &defrealm);
            let g = match read_store(store, proc, api) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let target = match prefetch(&g, &name, &req, api) {
                Ok(p) => p,
                Err(rep) => return Ok(rep),
            };
            let cid = target.id();
            if changepw || !stack.getstrs(actor, &cid) {
                return Ok(refused(api, KADM5_AUTH_GET));
            }
            match g.get_strings_in(&name, &req) {
                Ok(attrs) => Ok(encode_gstrings(api, &attrs)),
                Err(e) => Ok(generic_ret(api, kadm5_code(proc, &Error::from(e)))),
            }
        }
        SET_STRING => {
            let (api, name, prealm, key, value) = parse_sstring(args)?;
            let req = req_realm(&prealm, &defrealm);
            let checks = |g: &krb5_kdc::PrincipalStore| -> Result<(), Vec<u8>> {
                let cid = prefetch(g, &name, &req, api)?.id();
                if changepw || !stack.setstr(actor, &cid) {
                    return Err(refused(api, KADM5_AUTH_MODIFY));
                }
                if key.is_empty() {
                    return Err(generic_ret(api, KADM5_FAILURE));
                }
                Ok(())
            };
            match read_store(store, proc, API_V2) {
                Ok(g) => {
                    if let Err(rep) = checks(&g) {
                        return Ok(rep);
                    }
                }
                Err(rep) => return Ok(prefetch_failed(rep)),
            }
            let declared = match who.declare(
                proc,
                api,
                Operation::SetString,
                Some((&name, &req)),
                vec![named(&name, &req)],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(prefetch_failed(rep)),
            };
            if let Err(rep) = checks(&g) {
                return Ok(rep);
            }
            let changed = commit(&mut g, proc, api, declared, |s| {
                s.set_string_in(&name, &req, &key, value.as_deref(), actor)
            });
            Ok(done(changed, api))
        }
        CREATE_ALIAS => {
            let (alias, alias_realm, target, target_realm) = parse_alias(args)?;
            let alias_req = req_realm(&alias_realm, &defrealm);
            let target_req = req_realm(&target_realm, &defrealm);
            // MIT: `create_alias_2_svc` (server_stubs.c:1727-1758)
            // No lockdown check, as MIT.
            let ids = acl_id(&alias, &alias_req).zip(acl_id(&target, &target_req));
            if changepw || !ids.is_some_and(|(a, t)| stack.addalias(actor, &a, &t)) {
                return Ok(refused(API_V2, KADM5_AUTH_INSUFFICIENT));
            }
            let declared = match who.declare(
                proc,
                API_V2,
                Operation::CreateAlias,
                Some((&target, &target_req)),
                vec![named(&alias, &alias_req), named(&target, &target_req)],
                |_| {},
            ) {
                Ok(d) => d,
                Err(rep) => return Ok(rep),
            };
            let mut g = match write_store(store, proc, API_V2) {
                Ok(g) => g,
                Err(rep) => return Ok(rep),
            };
            let changed = commit(&mut g, proc, API_V2, declared, |s| {
                s.create_alias_in(&alias, &alias_req, &target, &target_req, actor)
            });
            Ok(done(changed, API_V2))
        }
        _ => Err(Error::ProcUnavail),
    }
}

pub(super) fn auth_code_for(proc: u32) -> u32 {
    match proc {
        CREATE_PRINCIPAL | CREATE_PRINCIPAL3 | CREATE_POLICY => KADM5_AUTH_ADD,
        DELETE_PRINCIPAL | DELETE_POLICY => KADM5_AUTH_DELETE,
        MODIFY_PRINCIPAL | MODIFY_POLICY | PURGEKEYS | SET_STRING => KADM5_AUTH_MODIFY,
        RENAME_PRINCIPAL | CREATE_ALIAS => KADM5_AUTH_INSUFFICIENT,
        GET_PRINCS | GET_POLS => KADM5_AUTH_LIST,
        CHPASS_PRINCIPAL | CHPASS_PRINCIPAL3 | CHRAND_PRINCIPAL | CHRAND_PRINCIPAL3 => {
            KADM5_AUTH_CHANGEPW
        }
        SETKEY_PRINCIPAL | SETKEY_PRINCIPAL3 | SETKEY_PRINCIPAL4 => KADM5_AUTH_SETKEY,
        EXTRACT_KEYS => KADM5_AUTH_EXTRACT,
        _ => KADM5_AUTH_GET,
    }
}

// MIT: `kadm5_setkey_principal_3` (lib/kadm5/srv/svr_principal.c:1519-1556)
fn setkey3_tuples(keys: &mut [krb5_kdc::KeyEntry], ks: &[(i32, i32)]) -> bool {
    if ks.is_empty() {
        return true;
    }
    if ks.len() != keys.len() || keys.iter().zip(ks).any(|(k, t)| k.etype.to_iana() != t.0) {
        return false;
    }
    for (k, &(_, salt_type)) in keys.iter_mut().zip(ks) {
        if salt_type > 0 {
            k.salt_type = Some(salt_type);
            k.kdb_salt = Some(Vec::new());
        }
    }
    true
}

pub(super) fn kadm5_code(proc: u32, e: &Error) -> u32 {
    let s = match e {
        Error::AclDenied | Error::KpropUnauthorized(_) => {
            crate::events::mark_refused(AdminOutcome::Denied);
            return auth_code_for(proc);
        }
        Error::NotFound => return KADM5_UNK_PRINC,
        Error::PassTooSoon { .. } => return KADM5_PASS_TOOSOON,
        Error::GarbageArgs | Error::ProcUnavail | Error::Reported => return KADM5_FAILURE,
        Error::PasswordPolicy(s) | Error::Inner(s) => s.as_str(),
    };
    if s.starts_with("Unsupported argument") || s == "Invalid argument" {
        return EINVAL;
    }
    if s.contains("min_length") || s == krb5_kdc::PWQUAL_EMPTY {
        KADM5_PASS_Q_TOOSHORT
    } else if s.contains("min_classes") {
        KADM5_PASS_Q_CLASS
    } else if s == krb5_kdc::PWQUAL_DICT || s == krb5_kdc::PWQUAL_PRINC {
        KADM5_PASS_Q_DICT
    } else if s.contains("history") {
        KADM5_PASS_REUSE
    } else if s.contains("setkey kvno") {
        KADM5_SETKEY_BAD_KVNO
    } else if s == "Multiple values for single or folded enctype" {
        KADM5_SETKEY_DUP_ENCTYPES
    } else if s == "Invalid key/salt tuples" {
        KADM5_BAD_KEYSALTS
    } else if s == "Cannot change protected principal" {
        KADM5_PROTECT_PRINCIPAL
    } else if s.contains("principal exists") {
        KADM5_DUP
    } else if s == "Alias target must be within the same realm" {
        KADM5_ALIAS_REALM
    } else if s == "Operation unsupported on alias principal name" {
        KRB5_KDB_ALIAS_UNSUPPORTED
    } else if s == krb5_kdc::XDR_FAILURE {
        KADM5_XDR_FAILURE
    } else if s == krb5_kdc::KDB_INUSE {
        KRB5_KDB_INUSE
    } else if s == "Unsupported salt type" {
        KRB5_KDB_BAD_SALTTYPE
    } else if let Some(&(_, code)) = s
        .strip_prefix("crypto: ")
        .and_then(|t| KEY_DATA_ERRORS.iter().find(|(text, _)| *text == t))
    {
        code
    } else {
        KADM5_FAILURE
    }
}

fn refused(api: u32, code: u32) -> Vec<u8> {
    crate::events::mark_refused(AdminOutcome::Denied);
    generic_ret(api, code)
}

pub(super) fn generic_ret(api: u32, code: u32) -> Vec<u8> {
    let mut w = XdrW::default();
    w.u32(api);
    w.u32(code);
    w.b
}
