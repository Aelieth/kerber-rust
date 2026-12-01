use std::sync::{Arc, PoisonError, RwLock};

use krb5_config::PluginRelations;
use krb5_kdc::{Acl, AdminOp, Restrictions};
use krb5_types::{PrincipalName, principal_compare, principal_from_unparsed};

/// Allow=0, Abstain=`KRB5_PLUGIN_NO_HANDLE`, else Deny; Deny stops the stack.
// MIT: `kadm5_auth_addprinc_fn` (include/krb5/kadm5_auth_plugin.h)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    Allow,
    Abstain,
    Deny,
}

/// Unset MIT vtable slot.
/// Unparsed `name@REALM`. Target is fetched.
pub trait Kadm5Auth: Send + Sync {
    /// `[plugins] kadm5_auth`.
    fn name(&self) -> &'static str;

    fn addprinc(&self, _client: &str, _target: &str) -> (Decision, Option<Restrictions>) {
        (Decision::Abstain, None)
    }
    fn modprinc(&self, _client: &str, _target: &str) -> (Decision, Option<Restrictions>) {
        (Decision::Abstain, None)
    }
    fn setstr(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn cpw(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn chrand(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn setkey(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn purgekeys(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn delprinc(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn renprinc(&self, _client: &str, _src: &str, _dest: &str) -> Decision {
        Decision::Abstain
    }
    fn getprinc(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn getstrs(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn extract(&self, _client: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
    fn listprincs(&self, _client: &str) -> Decision {
        Decision::Abstain
    }
    fn addpol(&self, _client: &str, _policy: &str) -> Decision {
        Decision::Abstain
    }
    fn modpol(&self, _client: &str, _policy: &str) -> Decision {
        Decision::Abstain
    }
    fn delpol(&self, _client: &str, _policy: &str) -> Decision {
        Decision::Abstain
    }
    /// `client_policy`: caller's realm.
    fn getpol(&self, _client: &str, _policy: &str, _client_policy: Option<&str>) -> Decision {
        Decision::Abstain
    }
    fn listpols(&self, _client: &str) -> Decision {
        Decision::Abstain
    }
    fn iprop(&self, _client: &str) -> Decision {
        Decision::Abstain
    }
    fn addalias(&self, _client: &str, _alias: &str, _target: &str) -> Decision {
        Decision::Abstain
    }
}

fn allow_if(ok: bool) -> Decision {
    if ok {
        Decision::Allow
    } else {
        Decision::Abstain
    }
}

// MIT: `kadm5_auth_acl_initvt` (kadmin/server/auth_acl.c)
pub struct AclModule(pub Arc<Acl>);

impl Kadm5Auth for AclModule {
    fn name(&self) -> &'static str {
        "acl"
    }
    fn addprinc(&self, client: &str, target: &str) -> (Decision, Option<Restrictions>) {
        if self.0.allows(client, AdminOp::Create, Some(target)) {
            (
                Decision::Allow,
                self.0.restrictions(client, Some(target)).cloned(),
            )
        } else {
            (Decision::Abstain, None)
        }
    }
    fn modprinc(&self, client: &str, target: &str) -> (Decision, Option<Restrictions>) {
        if self.0.allows(client, AdminOp::Modify, Some(target)) {
            (
                Decision::Allow,
                self.0.restrictions(client, Some(target)).cloned(),
            )
        } else {
            (Decision::Abstain, None)
        }
    }
    fn setstr(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Modify, Some(target)))
    }
    fn cpw(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::ChangePassword, Some(target)))
    }
    fn chrand(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::ChangePassword, Some(target)))
    }
    fn setkey(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::SetKey, Some(target)))
    }
    fn purgekeys(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Modify, Some(target)))
    }
    fn delprinc(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Delete, Some(target)))
    }
    // MIT: `acl_renprinc` (kadmin/server/auth_acl.c)
    fn renprinc(&self, client: &str, src: &str, dest: &str) -> Decision {
        allow_if(
            self.0.allows(client, AdminOp::Delete, Some(src))
                && self.0.allows(client, AdminOp::Create, Some(dest))
                && self.0.restrictions(client, Some(dest)).is_none(),
        )
    }
    fn getprinc(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Inquire, Some(target)))
    }
    fn getstrs(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Inquire, Some(target)))
    }
    fn extract(&self, client: &str, target: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Extract, Some(target)))
    }
    fn listprincs(&self, client: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::List, None))
    }
    fn addpol(&self, client: &str, _policy: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Create, None))
    }
    fn modpol(&self, client: &str, _policy: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Modify, None))
    }
    fn delpol(&self, client: &str, _policy: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Delete, None))
    }
    fn getpol(&self, client: &str, _policy: &str, _client_policy: Option<&str>) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Inquire, None))
    }
    fn listpols(&self, client: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::List, None))
    }
    fn iprop(&self, client: &str) -> Decision {
        allow_if(self.0.allows(client, AdminOp::Propagate, None))
    }
    // MIT: `acl_addalias` (kadmin/server/auth_acl.c)
    fn addalias(&self, client: &str, alias: &str, target: &str) -> Decision {
        allow_if(
            self.0.allows(client, AdminOp::Create, Some(alias))
                && self.0.restrictions(client, Some(alias)).is_none()
                && self.0.allows(client, AdminOp::Modify, Some(target)),
        )
    }
}

fn is_same_principal(client: &str, target: &str) -> bool {
    match (
        principal_from_unparsed(client, ""),
        principal_from_unparsed(target, ""),
    ) {
        (Ok((cn, cr)), Ok((tn, tr))) => principal_compare(&cn, &cr, &tn, &tr),
        _ => false,
    }
}

// MIT: `kadm5_auth_self_initvt` (kadmin/server/auth_self.c)
pub struct SelfModule;

impl Kadm5Auth for SelfModule {
    fn name(&self) -> &'static str {
        "self"
    }
    // MIT: `self_compare` (kadmin/server/auth_self.c)
    fn cpw(&self, client: &str, target: &str) -> Decision {
        allow_if(is_same_principal(client, target))
    }
    fn chrand(&self, client: &str, target: &str) -> Decision {
        allow_if(is_same_principal(client, target))
    }
    fn purgekeys(&self, client: &str, target: &str) -> Decision {
        allow_if(is_same_principal(client, target))
    }
    fn getprinc(&self, client: &str, target: &str) -> Decision {
        allow_if(is_same_principal(client, target))
    }
    fn getstrs(&self, client: &str, target: &str) -> Decision {
        allow_if(is_same_principal(client, target))
    }
    // MIT: `self_getpol` (kadmin/server/auth_self.c)
    fn getpol(&self, _client: &str, policy: &str, client_policy: Option<&str>) -> Decision {
        allow_if(client_policy == Some(policy))
    }
}

pub struct AuthStack {
    modules: Vec<Arc<dyn Kadm5Auth>>,
    acl: Option<(usize, Arc<Acl>)>,
    self_on: bool,
}

impl AuthStack {
    // MIT: `auth` (kadmin/server/auth.c:181-202)
    fn combine(&self, f: impl Fn(&dyn Kadm5Auth) -> Decision) -> bool {
        let mut authorized = false;
        for m in &self.modules {
            match f(m.as_ref()) {
                Decision::Allow => authorized = true,
                Decision::Deny => return false,
                Decision::Abstain => {}
            }
        }
        authorized
    }

    // MIT: `auth_restrict` (kadmin/server/auth.c:267-304)
    fn combine_restrict(
        &self,
        f: impl Fn(&dyn Kadm5Auth) -> (Decision, Option<Restrictions>),
    ) -> (bool, Vec<Restrictions>) {
        let mut authorized = false;
        let mut rss = Vec::new();
        for m in &self.modules {
            let (d, rs) = f(m.as_ref());
            if let Some(rs) = rs {
                rss.push(rs);
            }
            match d {
                Decision::Allow => authorized = true,
                Decision::Deny => return (false, rss),
                Decision::Abstain => {}
            }
        }
        (authorized, rss)
    }

    #[must_use]
    pub fn addprinc(&self, client: &str, target: &str) -> (bool, Vec<Restrictions>) {
        self.combine_restrict(|m| m.addprinc(client, target))
    }
    #[must_use]
    pub fn modprinc(&self, client: &str, target: &str) -> (bool, Vec<Restrictions>) {
        self.combine_restrict(|m| m.modprinc(client, target))
    }
    #[must_use]
    pub fn setstr(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.setstr(client, target))
    }
    #[must_use]
    pub fn cpw(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.cpw(client, target))
    }
    #[must_use]
    pub fn chrand(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.chrand(client, target))
    }
    #[must_use]
    pub fn setkey(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.setkey(client, target))
    }
    #[must_use]
    pub fn purgekeys(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.purgekeys(client, target))
    }
    #[must_use]
    pub fn delprinc(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.delprinc(client, target))
    }
    #[must_use]
    pub fn renprinc(&self, client: &str, src: &str, dest: &str) -> bool {
        self.combine(|m| m.renprinc(client, src, dest))
    }
    #[must_use]
    pub fn getprinc(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.getprinc(client, target))
    }
    #[must_use]
    pub fn getstrs(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.getstrs(client, target))
    }
    #[must_use]
    pub fn extract(&self, client: &str, target: &str) -> bool {
        self.combine(|m| m.extract(client, target))
    }
    #[must_use]
    pub fn listprincs(&self, client: &str) -> bool {
        self.combine(|m| m.listprincs(client))
    }
    #[must_use]
    pub fn addpol(&self, client: &str, policy: &str) -> bool {
        self.combine(|m| m.addpol(client, policy))
    }
    #[must_use]
    pub fn modpol(&self, client: &str, policy: &str) -> bool {
        self.combine(|m| m.modpol(client, policy))
    }
    #[must_use]
    pub fn delpol(&self, client: &str, policy: &str) -> bool {
        self.combine(|m| m.delpol(client, policy))
    }
    #[must_use]
    pub fn getpol(&self, client: &str, policy: &str, client_policy: Option<&str>) -> bool {
        self.combine(|m| m.getpol(client, policy, client_policy))
    }
    #[must_use]
    pub fn listpols(&self, client: &str) -> bool {
        self.combine(|m| m.listpols(client))
    }
    #[must_use]
    pub fn iprop(&self, client: &str) -> bool {
        self.combine(|m| m.iprop(client))
    }
    #[must_use]
    pub fn addalias(&self, client: &str, alias: &str, target: &str) -> bool {
        self.combine(|m| m.addalias(client, alias, target))
    }

    pub(crate) fn self_on(&self) -> bool {
        self.self_on
    }

    /// Non-UTF-8 target: only `acl` and `self`, by bytes.
    #[must_use]
    pub fn cpw_name(&self, client: &str, target: &PrincipalName, realm: &[u8]) -> bool {
        let op = AdminOp::ChangePassword;
        self.acl
            .as_ref()
            .is_some_and(|(_, a)| a.allows_name(client, op, target, realm))
            || (self.self_on && same_bytes(client, target, realm))
    }
}

// MIT: `self_compare` (kadmin/server/auth_self.c)
fn same_bytes(client: &str, target: &PrincipalName, realm: &[u8]) -> bool {
    principal_from_unparsed(client, "")
        .is_ok_and(|(n, r)| r.as_bytes() == realm && n.name_string == target.name_string)
}

pub struct Kadm5AuthConfig {
    stack: AuthStack,
}

impl Kadm5AuthConfig {
    /// `enable_only = self` drops `acl`.
    // MIT: `auth_init` (kadmin/server/auth.c:62-128)
    #[must_use]
    pub fn build(acl: Acl, extra: &[Arc<dyn Kadm5Auth>], relations: &PluginRelations) -> Self {
        let acl = Arc::new(acl);
        let acl_mod: Arc<dyn Kadm5Auth> = Arc::new(AclModule(Arc::clone(&acl)));
        let self_mod: Arc<dyn Kadm5Auth> = Arc::new(SelfModule);
        // MIT: `make_full_list` (lib/krb5/krb/plugin.c:223-235)
        let mut candidates: Vec<Arc<dyn Kadm5Auth>> = extra.to_vec();
        candidates.push(Arc::clone(&acl_mod));
        candidates.push(Arc::clone(&self_mod));
        let names: Vec<&str> = candidates.iter().map(|m| m.name()).collect();
        let kept = krb5_config::filter_plugin_modules(relations, &names);
        let mut left = candidates;
        let mut modules = Vec::with_capacity(kept.len());
        for want in kept {
            if let Some(index) = left.iter().position(|m| m.name() == want) {
                modules.push(left.remove(index));
            }
        }
        let acl_at = modules.iter().position(|m| Arc::ptr_eq(m, &acl_mod));
        let self_on = modules.iter().any(|m| Arc::ptr_eq(m, &self_mod));
        Self {
            stack: AuthStack {
                modules,
                acl: acl_at.map(|at| (at, acl)),
                self_on,
            },
        }
    }

    fn with_acl(&self, acl: Acl) -> Option<Self> {
        let &(at, _) = self.stack.acl.as_ref()?;
        let acl = Arc::new(acl);
        let mut modules = self.stack.modules.clone();
        *modules.get_mut(at)? = Arc::new(AclModule(Arc::clone(&acl)));
        Some(Self {
            stack: AuthStack {
                modules,
                acl: Some((at, acl)),
                self_on: self.stack.self_on,
            },
        })
    }

    #[must_use]
    pub fn from_acl(acl: Acl) -> Self {
        Self::build(acl, &[], &PluginRelations::default())
    }

    #[must_use]
    pub fn stack(&self) -> &AuthStack {
        &self.stack
    }
}

pub(crate) type AuthCell = Arc<RwLock<Arc<Kadm5AuthConfig>>>;

pub(crate) fn snapshot(cell: &AuthCell) -> Arc<Kadm5AuthConfig> {
    Arc::clone(&cell.read().unwrap_or_else(PoisonError::into_inner))
}

#[derive(Clone)]
pub struct AclSlot(AuthCell);

impl AclSlot {
    pub(crate) fn of(cell: &AuthCell) -> Option<Self> {
        snapshot(cell)
            .stack
            .acl
            .is_some()
            .then(|| Self(Arc::clone(cell)))
    }

    pub fn replace(&self, acl: Acl) {
        let mut cfg = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(next) = cfg.with_acl(acl) {
            *cfg = Arc::new(next);
        }
    }

    #[must_use]
    pub fn current(&self) -> Arc<Acl> {
        snapshot(&self.0)
            .stack
            .acl
            .as_ref()
            .map_or_else(|| Arc::new(Acl::none()), |(_, a)| Arc::clone(a))
    }
}
