//! No matching line denies, and * or x does not grant extract.

use crate::error::Error;
use crate::store::{AdminEnt, kadm5_mask};
use crate::store::{
    KDB_DISALLOW_ALL_TIX, KDB_DISALLOW_DUP_SKEY, KDB_DISALLOW_FORWARDABLE, KDB_DISALLOW_POSTDATED,
    KDB_DISALLOW_PROXIABLE, KDB_DISALLOW_RENEWABLE, KDB_DISALLOW_SVR, KDB_DISALLOW_TGT_BASED,
    KDB_LOCKDOWN_KEYS, KDB_NEW_PRINC, KDB_NO_AUTH_DATA_REQUIRED, KDB_OK_AS_DELEGATE,
    KDB_OK_TO_AUTH_AS_DELEGATE, KDB_PWCHANGE_SERVICE, KDB_REQUIRES_HW_AUTH, KDB_REQUIRES_PRE_AUTH,
    KDB_REQUIRES_PWCHANGE, KDB_SUPPORT_DESMD5,
};

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AclSyntaxError {
    lineno: usize,
    last_lineno: usize,
    line: Vec<u8>,
    message: Option<String>,
}

impl AclSyntaxError {
    #[must_use]
    pub fn lineno(&self) -> usize {
        self.lineno
    }

    #[must_use]
    pub fn last_lineno(&self) -> usize {
        self.last_lineno
    }

    #[must_use]
    pub fn line(&self) -> &[u8] {
        &self.line
    }

    #[must_use]
    pub fn message(&self) -> Option<&str> {
        self.message.as_deref()
    }

    // MIT: `load_acl_file` (auth_acl.c:417-423)
    #[must_use]
    pub fn located(&self, fname: &str) -> String {
        let shown = String::from_utf8_lossy(&self.line[..self.line.len().min(10)]);
        let at = format!("syntax error at line {} <{shown}...>", self.lineno);
        if fname.is_empty() {
            at
        } else {
            format!("{fname}: {at}")
        }
    }
}

impl std::fmt::Display for AclSyntaxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.message {
            Some(m) => f.write_str(m),
            None => f.write_str(&self.located("")),
        }
    }
}

impl std::error::Error for AclSyntaxError {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminOp {
    Create,
    Delete,
    Ktadd,
    ChangePassword,
    Inquire,
    Extract,
    Modify,
    SetKey,
    List,
    Propagate,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restrictions {
    pub clear_policy: bool,
    pub policy: Option<String>,
    pub max_life: Option<u64>,
    pub max_renewable_life: Option<u64>,
    pub expire: Option<u64>,
    pub pwexpire: Option<u64>,
    pub require_attrs: u32,
    pub forbid_attrs: u32,
    // MIT: `parse_restrictions` (auth_acl.c:189-192)
    pub attrs: bool,
}

impl Default for Restrictions {
    fn default() -> Self {
        Self {
            clear_policy: false,
            policy: None,
            max_life: None,
            max_renewable_life: None,
            expire: None,
            pwexpire: None,
            require_attrs: 0,
            forbid_attrs: !0,
            attrs: false,
        }
    }
}

impl Restrictions {
    // MIT: `auth_restrict` (kadmin/server/auth.c:267-272)
    // MIT: `create_principal_2_svc` (server_stubs.c:478-478)
    // MIT: `create_principal3_2_svc` (server_stubs.c:519-519)
    // MIT: `modify_principal_2_svc` (server_stubs.c:630-630)
    // MIT: `impose_restrictions` (kadmin/server/auth.c:205-265)
    /// A value under the cap stays, 0 included; the mask bit is set.
    pub fn impose(&self, ent: &mut AdminEnt, now: u32) {
        if self.attrs || self.require_attrs != 0 || self.forbid_attrs != !0 {
            ent.attributes |= self.require_attrs;
            ent.attributes &= self.forbid_attrs;
            ent.mask |= kadm5_mask::ATTRIBUTES;
        }
        if self.clear_policy {
            ent.mask &= !kadm5_mask::POLICY;
            ent.mask |= kadm5_mask::POLICY_CLR;
        } else if let Some(pol) = &self.policy {
            if ent.policy.as_deref() != Some(pol.as_str()) {
                ent.policy = Some(pol.clone());
            }
            ent.mask |= kadm5_mask::POLICY;
        }
        let cap_at = |d: u64| now.saturating_add(u32::try_from(d).unwrap_or(u32::MAX));
        if let Some(d) = self.expire {
            let cap = cap_at(d);
            if ent.mask & kadm5_mask::PRINC_EXPIRE_TIME == 0 || ent.princ_expire_time > cap {
                ent.princ_expire_time = cap;
            }
            ent.mask |= kadm5_mask::PRINC_EXPIRE_TIME;
        }
        if let Some(d) = self.pwexpire {
            let cap = cap_at(d);
            if ent.mask & kadm5_mask::PW_EXPIRATION == 0 || ent.pw_expiration > cap {
                ent.pw_expiration = cap;
            }
            ent.mask |= kadm5_mask::PW_EXPIRATION;
        }
        if let Some(d) = self.max_life {
            let cap = u32::try_from(d).unwrap_or(u32::MAX);
            if ent.mask & kadm5_mask::MAX_LIFE == 0 || ent.max_life > cap {
                ent.max_life = cap;
            }
            ent.mask |= kadm5_mask::MAX_LIFE;
        }
        if let Some(d) = self.max_renewable_life {
            let cap = u32::try_from(d).unwrap_or(u32::MAX);
            if ent.mask & kadm5_mask::MAX_RLIFE == 0 || ent.max_renewable_life > cap {
                ent.max_renewable_life = cap;
            }
            ent.mask |= kadm5_mask::MAX_RLIFE;
        }
    }
}

#[must_use]
pub fn default_principal_flags(spec: &str) -> u32 {
    principal_flags_spec(spec).0
}

// MIT: `kadm5_get_config_params` (alt_prof.c:603-627)
#[must_use]
/// An unconvertible word stops the loop, leaving the value unset.
pub fn principal_flags_spec(spec: &str) -> (u32, bool) {
    let c_space = |c: char| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r');
    let mut flags = 0u32;
    let mut rest = Some(spec);
    while let Some(sp) = rest {
        let cut = sp
            .find(',')
            .or_else(|| sp.find(' '))
            .or_else(|| sp.find('\t'));
        let word = if let Some(i) = cut {
            let w = &sp[..i];
            let keep = w
                .char_indices()
                .rev()
                .find(|&(j, c)| j == 0 || !c_space(c))
                .map_or(0, |(j, c)| j + c.len_utf8());
            rest = Some(sp[i + 1..].trim_start_matches(c_space));
            &w[..keep]
        } else {
            rest = None;
            sp
        };
        let mut toset = 0u32;
        let mut toclear = !0u32;
        if !flagspec_to_mask(word, &mut toset, &mut toclear) {
            return (flags, false);
        }
        flags = (flags | toset) & toclear;
    }
    (flags, true)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclEntry {
    lineno: usize,
    last_lineno: usize,
    client_text: String,
    ops_text: String,
    target_text: Option<String>,
    restrictions_text: Option<String>,
    grants: u16,
    client: Option<PrincPat>,
    target: Option<PrincPat>,
    restrictions: Option<Restrictions>,
}

impl AclEntry {
    #[must_use]
    pub fn lineno(&self) -> usize {
        self.lineno
    }

    #[must_use]
    pub fn last_lineno(&self) -> usize {
        self.last_lineno
    }

    #[must_use]
    pub fn client(&self) -> &str {
        &self.client_text
    }

    #[must_use]
    pub fn ops(&self) -> &str {
        &self.ops_text
    }

    #[must_use]
    pub fn target(&self) -> Option<&str> {
        self.target_text.as_deref()
    }

    #[must_use]
    pub fn restrictions_text(&self) -> Option<&str> {
        self.restrictions_text.as_deref()
    }

    #[must_use]
    pub fn restrictions(&self) -> Option<&Restrictions> {
        self.restrictions.as_ref()
    }

    #[must_use]
    pub fn permits(&self, op: AdminOp) -> bool {
        self.grants & op_bit(op) != 0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Acl {
    entries: Vec<AclEntry>,
}

impl Acl {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    // MIT: `acl_init` (auth_acl.c:554-555)
    #[must_use]
    pub fn none() -> Self {
        Self::new()
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        Self::parse_bytes_with_realm(text.as_bytes(), "")
    }

    pub fn parse_with_realm(text: &str, default_realm: &str) -> Result<Self, Error> {
        Self::parse_bytes_with_realm(text.as_bytes(), default_realm)
    }

    pub fn parse_bytes_with_realm(bytes: &[u8], default_realm: &str) -> Result<Self, Error> {
        Self::parse_located(bytes, default_realm, "").map_err(|e| Error::AclParse(e.to_string()))
    }

    pub fn parse_located(
        bytes: &[u8],
        default_realm: &str,
        fname: &str,
    ) -> Result<Self, AclSyntaxError> {
        let entries = parse_entries(bytes, default_realm, fname).collect::<Result<_, _>>()?;
        Ok(Self { entries })
    }

    /// Empty exactly when `parse_located` succeeds.
    #[must_use]
    pub fn check_all(bytes: &[u8], default_realm: &str) -> Vec<AclSyntaxError> {
        parse_entries(bytes, default_realm, "")
            .filter_map(Result::err)
            .collect()
    }

    #[cfg(any(test, feature = "test-hooks"))]
    pub fn allow_admin(admin: impl Into<String>) -> Result<Self, Error> {
        let client_text = admin.into();
        let client = Some(parse_princ_pat(&client_text)?);
        Ok(Self {
            entries: vec![AclEntry {
                lineno: 1,
                last_lineno: 1,
                client_text,
                ops_text: "*e".to_owned(),
                target_text: None,
                restrictions_text: None,
                grants: ALL_OPS,
                client,
                target: None,
                restrictions: None,
            }],
        })
    }

    // MIT: `acl_check` (kadmin/server/auth_acl.c)
    #[must_use]
    pub fn allows(&self, actor: &str, op: AdminOp, target: Option<&str>) -> bool {
        self.deciding(actor, target).is_some_and(|e| e.permits(op))
    }

    /// A target that isn't UTF-8, matched by its bytes.
    #[must_use]
    pub fn allows_name(
        &self,
        actor: &str,
        op: AdminOp,
        target: &krb5_types::PrincipalName,
        realm: &[u8],
    ) -> bool {
        let pat = PrincPat::of_name(target, realm);
        self.find_pat(actor, Some(&pat))
            .is_some_and(|e| e.permits(op))
    }

    #[must_use]
    pub fn restrictions_name(
        &self,
        actor: &str,
        target: &krb5_types::PrincipalName,
        realm: &[u8],
    ) -> Option<&Restrictions> {
        let pat = PrincPat::of_name(target, realm);
        self.find_pat(actor, Some(&pat))
            .and_then(|e| e.restrictions.as_ref())
    }

    pub fn check(&self, actor: &str, op: AdminOp, target: Option<&str>) -> Result<(), Error> {
        if self.allows(actor, op, target) {
            tracing::debug!(
                event = krb5_log::events::KDC_ACL,
                component = "krb5-kdc",
                outcome = "ok",
                actor,
                op = op_name(op),
            );
            return Ok(());
        }
        deny(actor, op)
    }

    pub fn check_name(
        &self,
        actor: &str,
        op: AdminOp,
        target: &krb5_types::PrincipalName,
        realm: &[u8],
    ) -> Result<(), Error> {
        if self.allows_name(actor, op, target, realm) {
            return Ok(());
        }
        deny(actor, op)
    }

    pub fn check_rename_name(
        &self,
        actor: &str,
        (src, src_realm): (&krb5_types::PrincipalName, &[u8]),
        (dest, dest_realm): (&krb5_types::PrincipalName, &[u8]),
    ) -> Result<(), Error> {
        self.check_name(actor, AdminOp::Delete, src, src_realm)?;
        self.check_name(actor, AdminOp::Create, dest, dest_realm)?;
        if self.restrictions_name(actor, dest, dest_realm).is_some() {
            return deny(actor, AdminOp::Create);
        }
        Ok(())
    }

    // MIT: `acl_renprinc` (auth_acl.c:638-648)
    /// The add line's restrictions deny a rename that otherwise matches.
    pub fn check_rename(&self, actor: &str, src: &str, dest: &str) -> Result<(), Error> {
        self.check(actor, AdminOp::Delete, Some(src))?;
        self.check(actor, AdminOp::Create, Some(dest))?;
        if self
            .deciding(actor, Some(dest))
            .is_some_and(|e| e.restrictions.is_some())
        {
            return deny(actor, AdminOp::Create);
        }
        Ok(())
    }

    // MIT: `acl_addalias` (auth_acl.c:723-734)
    /// An alias also needs modify on the target name.
    pub fn check_addalias(&self, actor: &str, alias: &str, target: &str) -> Result<(), Error> {
        self.check(actor, AdminOp::Create, Some(alias))?;
        if self
            .deciding(actor, Some(alias))
            .is_some_and(|e| e.restrictions.is_some())
        {
            return deny(actor, AdminOp::Create);
        }
        self.check(actor, AdminOp::Modify, Some(target))
    }

    #[must_use]
    pub fn restrictions(&self, actor: &str, target: Option<&str>) -> Option<&Restrictions> {
        self.deciding(actor, target)
            .and_then(|e| e.restrictions.as_ref())
    }

    #[must_use]
    pub fn entries(&self) -> &[AclEntry] {
        &self.entries
    }

    // MIT: `find_entry` (auth_acl.c:497-521)
    #[must_use]
    pub fn deciding(&self, actor: &str, target: Option<&str>) -> Option<&AclEntry> {
        let target_pat = target.and_then(|t| parse_princ_pat(t).ok());
        self.find_pat(actor, target_pat.as_ref())
    }

    /// Sound, not complete: a missing pair proves nothing.
    #[must_use]
    pub fn shadowed(&self) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        for (i, b) in self.entries.iter().enumerate() {
            if let Some(a) = self.entries[..i].iter().find(|a| entry_covers(a, b)) {
                out.push((b.lineno, a.lineno));
            }
        }
        out
    }

    fn find_pat(&self, actor: &str, target_pat: Option<&PrincPat>) -> Option<&AclEntry> {
        let actor_pat = parse_princ_pat(actor).ok()?;
        for e in &self.entries {
            let mut ws = WildState::default();
            if let Some(ref client) = e.client
                && !match_princ(client, &actor_pat, false, Some(&mut ws))
            {
                continue;
            }
            if let Some(ref tpat) = e.target {
                let Some(actual) = target_pat else {
                    continue;
                };
                if !match_princ(tpat, actual, true, Some(&mut ws)) {
                    continue;
                }
            }
            return Some(e);
        }
        None
    }
}

const ALL_OPS: u16 = 0x1ff;

// MIT: `acl_op_table` (auth_acl.c:71-84)
fn op_bit(op: AdminOp) -> u16 {
    match op {
        AdminOp::Create => 1,
        AdminOp::Delete => 2,
        AdminOp::Inquire => 4,
        AdminOp::Ktadd | AdminOp::Extract => 8,
        AdminOp::ChangePassword => 16,
        AdminOp::Modify => 32,
        AdminOp::SetKey => 64,
        AdminOp::List => 128,
        AdminOp::Propagate => 256,
    }
}

fn deny(actor: &str, op: AdminOp) -> Result<(), Error> {
    tracing::debug!(
        event = krb5_log::events::KDC_ACL,
        component = "krb5-kdc",
        outcome = "error",
        actor,
        op = op_name(op),
        error = "ACL denied",
    );
    Err(Error::AclDenied)
}

fn op_name(op: AdminOp) -> &'static str {
    match op {
        AdminOp::Create => "create",
        AdminOp::Delete => "delete",
        AdminOp::Ktadd => "ktadd",
        AdminOp::ChangePassword => "cpw",
        AdminOp::Inquire => "inquire",
        AdminOp::Extract => "extract",
        AdminOp::Modify => "modify",
        AdminOp::SetKey => "setkey",
        AdminOp::List => "list",
        AdminOp::Propagate => "propagate",
    }
}

const ACL_WS: [char; 7] = [' ', '\t', '\n', '\u{000c}', '\u{000b}', '\r', ','];

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrincPat {
    components: Vec<Vec<u8>>,
    realm: Vec<u8>,
}

impl PrincPat {
    fn of_name(name: &krb5_types::PrincipalName, realm: &[u8]) -> Self {
        Self {
            components: name
                .name_string
                .iter()
                .map(|c| c.as_bytes().to_vec())
                .collect(),
            realm: realm.to_vec(),
        }
    }
}

fn entry_covers(a: &AclEntry, b: &AclEntry) -> bool {
    let client = match (&a.client, &b.client) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(pa), Some(pb)) => pat_covers(pa, pb),
    };
    let target = match (&a.target, &b.target) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(pa), Some(pb)) if pa.components.iter().any(|c| is_backref(c)) => {
            a.client == b.client && pa == pb
        }
        (Some(pa), Some(pb)) => pat_covers(pa, pb),
    };
    client && target
}

fn pat_covers(a: &PrincPat, b: &PrincPat) -> bool {
    a.components.len() == b.components.len()
        && (a.realm == b"*" || a.realm == b.realm)
        && a.components
            .iter()
            .zip(&b.components)
            .all(|(x, y)| x == b"*" || x == y)
}

fn is_backref(c: &[u8]) -> bool {
    matches!(c, [b'*', b'1'..=b'9'])
}

#[derive(Default)]
struct WildState {
    backref: Vec<Vec<u8>>,
}

fn parse_entries<'a>(
    bytes: &[u8],
    default_realm: &'a str,
    fname: &'a str,
) -> impl Iterator<Item = Result<AclEntry, AclSyntaxError>> + 'a {
    acl_lines(bytes)
        .into_iter()
        .map(move |(lineno, last_lineno, line)| {
            let parsed = std::str::from_utf8(&line)
                .map_err(|_| None)
                .and_then(|text| parse_line(text, (lineno, last_lineno), default_realm, fname));
            parsed.map_err(|message| AclSyntaxError {
                lineno,
                last_lineno,
                line,
                message,
            })
        })
}

// MIT: `get_line` (auth_acl.c:102-153)
/// A NUL ends a 127-byte read, and a # line ending in \ swallows the next.
fn acl_lines(bytes: &[u8]) -> Vec<(usize, usize, Vec<u8>)> {
    const READ: usize = 127;
    let mut out = Vec::new();
    let mut rest = bytes;
    let mut lineno = 1;
    let mut incr = 0;
    let mut open = false;
    let mut buf: Vec<u8> = Vec::new();
    loop {
        if rest.is_empty() {
            if buf.first().is_some_and(|&b| b != b'#') {
                out.push((lineno, lineno + incr + usize::from(open) - 1, buf));
            }
            return out;
        }
        let window = &rest[..rest.len().min(READ)];
        let n = window
            .iter()
            .position(|&b| b == b'\n')
            .map_or(window.len(), |i| i + 1);
        let read = &rest[..n];
        rest = &rest[n..];
        buf.extend_from_slice(read.split(|&b| b == 0).next().unwrap_or_default());
        open = buf.last() != Some(&b'\n');
        if open {
            continue;
        }
        incr += 1;
        buf.pop();
        if buf.last() == Some(&b'\\') {
            buf.pop();
        } else if buf.first().is_none_or(|&b| b == b'#') {
            lineno += incr;
            incr = 0;
            buf.clear();
        } else {
            out.push((lineno, lineno + incr - 1, std::mem::take(&mut buf)));
            lineno += incr;
            incr = 0;
        }
    }
}

// MIT: `parse_line` (auth_acl.c:360-364)
// MIT: `parse_entry` (auth_acl.c:276-312)
fn parse_line(
    line: &str,
    (lineno, last_lineno): (usize, usize),
    default_realm: &str,
    fname: &str,
) -> Result<AclEntry, Option<String>> {
    let (client_s, ops, target_s, rs_s) = split_fields(line);
    if client_s.is_empty() || ops.is_empty() {
        return Err(None);
    }
    let mut grants = 0;
    for ch in ops.chars() {
        let rop = ch.to_ascii_lowercase();
        let bits = match rop {
            'a' => op_bit(AdminOp::Create),
            'd' => op_bit(AdminOp::Delete),
            'i' => op_bit(AdminOp::Inquire),
            'e' => op_bit(AdminOp::Extract),
            'c' => op_bit(AdminOp::ChangePassword),
            'm' => op_bit(AdminOp::Modify),
            's' => op_bit(AdminOp::SetKey),
            'l' => op_bit(AdminOp::List),
            'p' => op_bit(AdminOp::Propagate),
            '*' | 'x' => ALL_OPS & !op_bit(AdminOp::Extract),
            _ => {
                return Err(Some(format!("Unrecognized ACL operation '{ch}' in {line}")));
            }
        };
        // An upper-case letter revokes that operation.
        if rop == ch {
            grants |= bits;
        } else {
            grants &= !bits;
        }
    }
    let client = if client_s == "*" {
        None
    } else {
        Some(
            parse_princ_pat_in(&client_s, default_realm)
                .map_err(|_| Some(format!("Cannot parse client principal '{client_s}'")))?,
        )
    };
    let target = match target_s.as_deref() {
        None | Some("*") => None,
        Some(t) => Some(
            parse_princ_pat_in(t, default_realm)
                .map_err(|_| Some(format!("Cannot parse target principal '{t}'")))?,
        ),
    };
    let restrictions = match rs_s.as_deref() {
        None => None,
        Some(rs) => Some(parse_restrictions(rs).map_err(|_| {
            Some(if fname.is_empty() {
                format!("invalid restrictions: {rs}")
            } else {
                format!("{fname}: invalid restrictions: {rs}")
            })
        })?),
    };
    Ok(AclEntry {
        lineno,
        last_lineno,
        client_text: client_s,
        ops_text: ops,
        target_text: target_s,
        restrictions_text: rs_s,
        grants,
        client,
        target,
        restrictions,
    })
}

fn split_fields(line: &str) -> (String, String, Option<String>, Option<String>) {
    let line = line.trim_end_matches([' ', '\t', '\n', '\u{000c}', '\u{000b}', '\r']);
    let mut rest = line;
    let mut take = || {
        rest = rest.trim_start_matches(ACL_WS.as_slice());
        if rest.is_empty() {
            return None;
        }
        let end = rest.find(ACL_WS.as_slice()).unwrap_or(rest.len());
        let field = rest[..end].to_owned();
        rest = &rest[end..];
        Some(field)
    };
    let client = take().unwrap_or_default();
    let ops = take().unwrap_or_default();
    let target = take();
    rest = rest.trim_start_matches(ACL_WS.as_slice());
    let rs = if rest.is_empty() {
        None
    } else {
        Some(rest.to_owned())
    };
    (client, ops, target, rs)
}

fn parse_princ_pat(s: &str) -> Result<PrincPat, Error> {
    parse_princ_pat_in(s, "")
}

fn parse_princ_pat_in(s: &str, default_realm: &str) -> Result<PrincPat, Error> {
    if s.is_empty() {
        return Err(Error::AclParse(format!("Cannot parse principal '{s}'")));
    }
    let (components, realm) = krb5_types::parse_name(s, default_realm)
        .map_err(|_| Error::AclParse(format!("Cannot parse principal '{s}'")))?;
    Ok(PrincPat {
        components: components.into_iter().map(String::into_bytes).collect(),
        realm: realm.into_bytes(),
    })
}

fn parse_restrictions(str: &str) -> Result<Restrictions, Error> {
    let mut rs = Restrictions::default();
    let tokens: Vec<&str> = str
        .split(ACL_WS.as_slice())
        .filter(|t| !t.is_empty())
        .collect();
    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i];
        if flagspec_to_mask(token, &mut rs.require_attrs, &mut rs.forbid_attrs) {
            rs.attrs = true;
            i += 1;
            continue;
        }
        if token == "-clearpolicy" {
            rs.clear_policy = true;
            i += 1;
            continue;
        }
        let arg = tokens.get(i + 1).copied();
        let Some(arg) = arg else {
            return Err(Error::AclParse(format!("invalid restrictions: {str}")));
        };
        if token == "-policy" {
            if rs.policy.is_some() {
                return Err(Error::AclParse(format!("invalid restrictions: {str}")));
            }
            rs.policy = Some(arg.to_owned());
            i += 2;
            continue;
        }
        let Some(delta) = parse_deltat(arg) else {
            return Err(Error::AclParse(format!("invalid restrictions: {str}")));
        };
        match token {
            "-expire" => rs.expire = Some(delta),
            "-pwexpire" => rs.pwexpire = Some(delta),
            "-maxlife" => rs.max_life = Some(delta),
            "-maxrenewlife" => rs.max_renewable_life = Some(delta),
            _ => return Err(Error::AclParse(format!("invalid restrictions: {str}"))),
        }
        i += 2;
    }
    Ok(rs)
}

// MIT: `ftbl` (kadm5/str_conv.c:50-94)
// MIT: `NFTBL` (kadm5/str_conv.c:95-95)
const FLAG_TABLE: &[(&str, u32, bool)] = &[
    ("allow_postdated", KDB_DISALLOW_POSTDATED, true),
    ("postdateable", KDB_DISALLOW_POSTDATED, true),
    ("disallow_postdated", KDB_DISALLOW_POSTDATED, false),
    ("allow_forwardable", KDB_DISALLOW_FORWARDABLE, true),
    ("forwardable", KDB_DISALLOW_FORWARDABLE, true),
    ("disallow_forwardable", KDB_DISALLOW_FORWARDABLE, false),
    ("allow_tgs_req", KDB_DISALLOW_TGT_BASED, true),
    ("tgt_based", KDB_DISALLOW_TGT_BASED, true),
    ("disallow_tgt_based", KDB_DISALLOW_TGT_BASED, false),
    ("allow_renewable", KDB_DISALLOW_RENEWABLE, true),
    ("renewable", KDB_DISALLOW_RENEWABLE, true),
    ("disallow_renewable", KDB_DISALLOW_RENEWABLE, false),
    ("allow_proxiable", KDB_DISALLOW_PROXIABLE, true),
    ("proxiable", KDB_DISALLOW_PROXIABLE, true),
    ("disallow_proxiable", KDB_DISALLOW_PROXIABLE, false),
    ("allow_dup_skey", KDB_DISALLOW_DUP_SKEY, true),
    ("dup_skey", KDB_DISALLOW_DUP_SKEY, true),
    ("disallow_dup_skey", KDB_DISALLOW_DUP_SKEY, false),
    ("allow_tickets", KDB_DISALLOW_ALL_TIX, true),
    ("allow_tix", KDB_DISALLOW_ALL_TIX, true),
    ("disallow_all_tix", KDB_DISALLOW_ALL_TIX, false),
    ("preauth", KDB_REQUIRES_PRE_AUTH, false),
    ("requires_pre_auth", KDB_REQUIRES_PRE_AUTH, false),
    ("requires_preauth", KDB_REQUIRES_PRE_AUTH, false),
    ("hwauth", KDB_REQUIRES_HW_AUTH, false),
    ("requires_hw_auth", KDB_REQUIRES_HW_AUTH, false),
    ("requires_hwauth", KDB_REQUIRES_HW_AUTH, false),
    ("needchange", KDB_REQUIRES_PWCHANGE, false),
    ("pwchange", KDB_REQUIRES_PWCHANGE, false),
    ("requires_pwchange", KDB_REQUIRES_PWCHANGE, false),
    ("allow_svr", KDB_DISALLOW_SVR, true),
    ("service", KDB_DISALLOW_SVR, true),
    ("disallow_svr", KDB_DISALLOW_SVR, false),
    ("password_changing_service", KDB_PWCHANGE_SERVICE, false),
    ("pwchange_service", KDB_PWCHANGE_SERVICE, false),
    ("pwservice", KDB_PWCHANGE_SERVICE, false),
    ("md5", KDB_SUPPORT_DESMD5, false),
    ("support_desmd5", KDB_SUPPORT_DESMD5, false),
    ("new_princ", KDB_NEW_PRINC, false),
    ("ok_as_delegate", KDB_OK_AS_DELEGATE, false),
    ("ok_to_auth_as_delegate", KDB_OK_TO_AUTH_AS_DELEGATE, false),
    ("no_auth_data_required", KDB_NO_AUTH_DATA_REQUIRED, false),
    ("lockdown_keys", KDB_LOCKDOWN_KEYS, false),
];

// MIT: `krb5_flagspec_to_mask` (kadm5/str_conv.c:171-197)
// MIT: `kadmin_parse_princ_args` (kadmin.c:1164-1165)
#[must_use]
pub fn kadmin_flagspec(spec: &str) -> Option<(u32, u32)> {
    let (req_neg, body) = spec
        .strip_prefix('-')
        .map(|rest| (true, rest))
        .or_else(|| spec.strip_prefix('+').map(|rest| (false, rest)))?;
    if body.is_empty() {
        return None;
    }
    let s: String = body
        .chars()
        .map(|c| {
            let c = if c == '-' { '_' } else { c };
            c.to_ascii_lowercase()
        })
        .collect();
    let (flag, mut invert) = FLAG_TABLE
        .iter()
        .copied()
        .find(|(n, _, _)| *n == s)
        .map(|(_, flag, invert)| (flag, invert))
        .or_else(|| Some((hex_flag32(s.strip_prefix("0x")?), false)))?;
    if req_neg {
        invert = !invert;
    }
    if invert {
        Some((0, flag))
    } else {
        Some((flag, 0))
    }
}

// MIT: `krb5_flagspec_to_mask` (kadm5/str_conv.c:170-198)
fn flagspec_to_mask(spec: &str, toset: &mut u32, toclear: &mut u32) -> bool {
    let (req_neg, body) = if let Some(rest) = spec.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = spec.strip_prefix('+') {
        (false, rest)
    } else {
        (false, spec)
    };
    let s: String = body
        .chars()
        .map(|c| {
            let c = if c == '-' { '_' } else { c };
            c.to_ascii_lowercase()
        })
        .collect();
    let (flag, mut invert) =
        if let Some((_, flag, invert)) = FLAG_TABLE.iter().copied().find(|(n, _, _)| *n == s) {
            (flag, invert)
        } else if let Some(hex) = s.strip_prefix("0x") {
            (hex_flag32(hex), false)
        } else {
            return false;
        };
    if req_neg {
        invert = !invert;
    }
    if invert {
        *toclear &= !flag;
    } else {
        *toset |= flag;
    }
    true
}

// MIT: `raw_flagspec_to_mask` (kadm5/str_conv.c:147-152)
fn hex_flag32(hex: &str) -> u32 {
    let digits: String = hex.chars().take_while(char::is_ascii_hexdigit).collect();
    let v = u64::from_str_radix(&digits, 16).unwrap_or(0);
    u32::try_from(v & 0xffff_ffff).unwrap_or(0)
}

fn parse_deltat(s: &str) -> Option<u64> {
    let v = krb5_types::deltat::parse(s).ok()?;
    u64::try_from(v).ok()
}

/// * matches one whole component; *N is that component of the client.
// MIT: `match_data` (kadmin/server/auth_acl.c:444-467)
fn match_data(pat: &[u8], actual: &[u8], targetflag: bool, ws: Option<&mut WildState>) -> bool {
    if pat == b"*" {
        if let Some(ws) = ws
            && !targetflag
            && ws.backref.len() < 9
        {
            ws.backref.push(actual.to_vec());
        }
        return true;
    }
    if targetflag
        && let Some(ws) = ws
        && pat.len() == 2
        && pat[0] == b'*'
        && (b'1'..=b'9').contains(&pat[1])
    {
        let n = usize::from(pat[1] - b'1');
        return ws.backref.get(n).is_some_and(|s| s == actual);
    }
    pat == actual
}

fn match_princ(
    pat: &PrincPat,
    actual: &PrincPat,
    targetflag: bool,
    mut ws: Option<&mut WildState>,
) -> bool {
    if pat.components.len() != actual.components.len() {
        return false;
    }
    if !match_data(&pat.realm, &actual.realm, targetflag, None) {
        return false;
    }
    for (p, a) in pat.components.iter().zip(actual.components.iter()) {
        if !match_data(p, a, targetflag, ws.as_deref_mut()) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acl_uppercase_letter_revokes() {
        let acl = Acl::parse("admin@KERBER.TEST *D\n").unwrap();
        assert!(
            acl.check("admin@KERBER.TEST", AdminOp::Create, None)
                .is_ok()
        );
        assert_eq!(
            acl.check("admin@KERBER.TEST", AdminOp::Delete, None)
                .unwrap_err(),
            Error::AclDenied
        );
        assert!(
            acl.check("admin@KERBER.TEST", AdminOp::Inquire, None)
                .is_ok()
        );
    }

    #[test]
    fn acl_unknown_op_letter_is_load_error() {
        let err = Acl::parse("bad@KERBER.TEST aZ\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("Unrecognized ACL operation 'Z' in bad@KERBER.TEST aZ"),
            "{err}"
        );
    }

    #[test]
    fn acl_flag_aliases_parse() {
        let acl = Acl::parse(
            "admin@KERBER.TEST a *@KERBER.TEST -preauth +disallow_svr +0x80 -Allow-Tix\n",
        )
        .unwrap();
        let rs = acl
            .restrictions("admin@KERBER.TEST", Some("user@KERBER.TEST"))
            .expect("rs");
        assert_ne!(rs.require_attrs & KDB_DISALLOW_SVR, 0);
        assert_ne!(rs.require_attrs & KDB_DISALLOW_ALL_TIX, 0);
        assert_ne!(rs.require_attrs & KDB_REQUIRES_PRE_AUTH, 0);
        assert_eq!(rs.forbid_attrs & KDB_REQUIRES_PRE_AUTH, 0);
    }

    #[test]
    fn acl_comment_only_at_column_zero() {
        let acl = Acl::parse("# full line\nadmin@KERBER.TEST a\n").unwrap();
        assert!(
            acl.check("admin@KERBER.TEST", AdminOp::Create, None)
                .is_ok()
        );
        assert!(Acl::parse("   # not a comment\n").is_err());
        assert!(Acl::parse("   \n").is_err());
    }

    #[test]
    fn acl_lines_are_mit_s_get_line_lines() {
        let nul = Acl::parse("admin@KERBER.TEST a\0 junk\n").unwrap();
        assert!(
            nul.check("admin@KERBER.TEST", AdminOp::Create, None)
                .is_ok()
        );
        assert!(Acl::parse("admin@KERBER.TEST a\0 junk\nb@KERBER.TEST i\n").is_err());
        assert!(Acl::parse("admin@KERBER.TEST a\\").is_err());
        let long = format!("{}@KERBER.TEST i\nadmin@KERBER.TEST a\n", "p".repeat(200));
        assert_eq!(Acl::parse(&long).unwrap().entries.len(), 2);
    }

    #[test]
    fn acl_check_all_skips_bad_lines_and_agrees_with_parse_located() {
        let text = b"# c\nok@R a\n\nbad@R Z\nx@R \\\n Q\nok2@R i";
        let spans: Vec<_> = Acl::check_all(text, "R")
            .iter()
            .map(|e| (e.lineno(), e.last_lineno()))
            .collect();
        assert_eq!(spans, [(4, 4), (5, 6)]);
        for t in [
            &text[..],
            b"ok@R a\n",
            b"",
            b"a@R \\\n",
            b"\xff@R a\n",
            b"a@R a\0x\nb@R i\n",
            b"a@R a\r\n",
            b"a@R a *@R -nope\n",
        ] {
            let first = Acl::parse_located(t, "R", "").err();
            assert_eq!(Acl::check_all(t, "R").first(), first.as_ref());
        }
    }

    #[test]
    fn acl_entries_keep_text_and_deciding_agrees_with_allows() {
        use AdminOp as O;
        let nine = [
            O::Create,
            O::Delete,
            O::Inquire,
            O::Extract,
            O::ChangePassword,
            O::Modify,
            O::SetKey,
            O::List,
            O::Propagate,
        ];
        for (ch, op) in "adiecmslp".chars().zip(nine) {
            let acl = Acl::parse(&format!("u@R {ch}\n")).unwrap();
            assert_eq!(
                nine.map(|o| acl.entries()[0].permits(o)),
                nine.map(|o| o == op)
            );
        }
        for all in ["*", "x"] {
            let acl = Acl::parse(&format!("u@R {all}\n")).unwrap();
            let got = nine.map(|o| acl.entries()[0].permits(o));
            assert_eq!(got, nine.map(|o| o != O::Extract));
        }
        let acl =
            Acl::parse("# c\n*/admin@R i\nu@R aD \\\n */*@R -maxlife 1h\n*@R *e *1@R\n").unwrap();
        let e = &acl.entries()[1];
        let text = (e.client(), e.ops(), e.target(), e.restrictions_text());
        assert_eq!((e.lineno(), e.last_lineno()), (3, 4));
        assert_eq!(text, ("u@R", "aD", Some("*/*@R"), Some("-maxlife 1h")));
        for a in ["u@R", "x/admin@R", "v@R", "bad\\"] {
            for t in [None, Some("u@R"), Some("x/y@R"), Some("v@R"), Some("bad\\")] {
                for op in nine.into_iter().chain([O::Ktadd]) {
                    let via = acl.deciding(a, t).is_some_and(|e| e.permits(op));
                    assert_eq!(acl.allows(a, op, t), via);
                }
            }
        }
    }

    #[test]
    fn acl_shadowed_is_sound_and_finds_the_plain_cases() {
        let acl = Acl::parse(concat!(
            "# rights\n*/admin@R *\nu@R a\nu@R d\n*@R i u@R\nv@R i *@R\nv@R l x@R\n",
            "w/*@R c *1@R\nw/*@R m *1@R\nw/x@R m *1@R\n*@* m\nz@Q m\nw/x@R a *@*\n",
        ))
        .unwrap();
        let shadowed = acl.shadowed();
        assert_eq!(shadowed, [(4, 3), (7, 6), (9, 8), (12, 11)]);
        let pats = acl
            .entries
            .iter()
            .flat_map(|e| e.client.iter().chain(&e.target));
        let mut comps = std::collections::BTreeSet::from(["fresh".to_owned()]);
        let mut realms = std::collections::BTreeSet::from(["OTHER".to_owned()]);
        for p in pats {
            comps.extend(
                p.components
                    .iter()
                    .map(|c| String::from_utf8_lossy(c).into_owned()),
            );
            realms.insert(String::from_utf8_lossy(&p.realm).into_owned());
        }
        let mut names = vec![None];
        for r in &realms {
            names.push(Some(format!("f/f/f@{r}")));
            for c in &comps {
                names.push(Some(format!("{c}@{r}")));
                names.extend(comps.iter().map(|d| Some(format!("{c}/{d}@{r}"))));
            }
        }
        for a in names.iter().flatten() {
            for t in &names {
                if let Some(e) = acl.deciding(a, t.as_deref()) {
                    assert!(!shadowed.iter().any(|&(b, _)| b == e.lineno()), "{a} {t:?}");
                }
            }
        }
    }

    #[test]
    fn acl_backslash_continuation() {
        let acl = Acl::parse("admin@KERBER.TEST \\\n a\n").unwrap();
        assert!(
            acl.check("admin@KERBER.TEST", AdminOp::Create, None)
                .is_ok()
        );
    }

    #[test]
    fn acl_crlf_backslash_does_not_continue() {
        let err = Acl::parse("admin@KERBER.TEST \\\r\n a\n").unwrap_err();
        assert!(
            err.to_string().contains("Unrecognized ACL operation"),
            "{err}"
        );
        assert!(
            Acl::parse("admin@KERBER.TEST a\r\n")
                .unwrap()
                .check("admin@KERBER.TEST", AdminOp::Create, None)
                .is_ok()
        );
    }

    #[test]
    fn acl_hex_flag_truncates_to_32bit() {
        let acl = Acl::parse("admin@KERBER.TEST a *@KERBER.TEST +0x1ffffffff\n").unwrap();
        let rs = acl
            .restrictions("admin@KERBER.TEST", Some("user@KERBER.TEST"))
            .expect("rs");
        assert_eq!(rs.require_attrs, 0xffff_ffff);
    }

    #[test]
    fn acl_allow_admin_rejects_unparseable() {
        assert!(Acl::allow_admin("").is_err());
        assert!(Acl::allow_admin(r"foo\").is_err());
        assert!(Acl::allow_admin("a//b@KERBER.TEST").is_ok());
    }

    #[test]
    fn acl_star_admin_does_not_match_escaped_slash() {
        let acl = Acl::parse("*/admin@KERBER.TEST *\n").unwrap();
        assert_eq!(
            acl.check(r"foo\/admin@KERBER.TEST", AdminOp::Create, None)
                .unwrap_err(),
            Error::AclDenied
        );
        assert!(
            acl.check("admin/admin@KERBER.TEST", AdminOp::Create, None)
                .is_ok()
        );
    }

    #[test]
    fn acl_target_realm_is_compared() {
        let acl = Acl::parse("admin@KERBER.TEST a *@OTHER.REALM\n").unwrap();
        assert!(
            acl.check(
                "admin@KERBER.TEST",
                AdminOp::Create,
                Some("user@OTHER.REALM")
            )
            .is_ok()
        );
        assert_eq!(
            acl.check(
                "admin@KERBER.TEST",
                AdminOp::Create,
                Some("user@KERBER.TEST")
            )
            .unwrap_err(),
            Error::AclDenied
        );
    }

    #[test]
    fn acl_unknown_restriction_is_load_error() {
        assert!(Acl::parse("admin@KERBER.TEST * *@KERBER.TEST -notatoken\n").is_err());
    }
}
