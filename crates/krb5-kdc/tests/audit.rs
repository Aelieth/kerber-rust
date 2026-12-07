//! Audit record fields: the issue log, `tkt_id`, the TestAudit field names, `ktypes2str`,
//! and the TGS audit seed and unknown-server stage.

use krb5_asn1::encode;
use krb5_kdc::testrealm::TestAudit;
use krb5_kdc::testrealm::{TEST_REALM, TEST_USER, bootstrap_documented};
use krb5_kdc::{AuditState, KdcAudit, SRVC_PRINC, make_tkt_id};
use krb5_protocol::{as_req, pa_enc_timestamp, tgs_req};

use krb5_testkit::{TgsReqBuilder, issue_tgt, scratch_dir, user};
use krb5_types::{HostAddress, KdcOptions, PrincipalName, err, flag_bit};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

#[test]
fn tkt_id_is_sha256_of_ticket_ciphertext() {
    let (store, _) = bootstrap_documented().unwrap();
    let key = store
        .get_name(&user())
        .unwrap()
        .best_key()
        .unwrap()
        .key
        .clone();
    let req = as_req(
        user(),
        TEST_REALM,
        2010,
        Some(vec![pa_enc_timestamp(&key).unwrap()]),
    )
    .unwrap();
    let issued = krb5_kdc::issue_as(&store, &req).unwrap();
    let cipher = issued.rep.0.ticket.enc_part.cipher.as_ref();
    let id = make_tkt_id(cipher);
    assert_eq!(id.len(), 64);
    assert!(
        id.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase()),
        "{id}"
    );
    assert_eq!(id, make_tkt_id(cipher));
    let hash = Sha256::digest(cipher);
    let independent: String = hash
        .iter()
        .flat_map(|b| [b >> 4, b & 0x0f])
        .map(|n| char::from(b"0123456789ABCDEF"[usize::from(n)]))
        .collect();
    assert_eq!(id, independent);
}

fn audit_lines(path: &std::path::Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(str::to_string)
        .filter(|l| l.contains("\"event_name\""))
        .collect()
}

fn json_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":");
    let rest = line.split(&pat).nth(1)?;
    if let Some(s) = rest.strip_prefix('"') {
        return s.split('"').next();
    }
    rest.split([',', '}']).next().map(str::trim)
}

#[test]
fn unknown_server_failure_is_srvc_princ() {
    let dir = scratch_dir("f5-tgs-srvc");
    let path = dir.join("au.log");
    let (mut store, _) = bootstrap_documented().unwrap();
    store
        .policy
        .plugins
        .set_audit(Arc::new(TestAudit::open(&path).unwrap()));
    let tgt = issue_tgt(&store, TEST_USER, 5103);
    let nosuch = PrincipalName::new(PrincipalName::NT_SRV_HST, ["host", "nosuch.kerber.test"]);
    let tgs = tgs_req(
        tgt.rep.0.ticket.clone(),
        &tgt.session_key,
        TEST_REALM,
        &user(),
        nosuch,
        TEST_REALM,
        5104,
    )
    .unwrap();
    let bytes = krb5_kdc::handle_request(&store, &encode(&tgs).unwrap()).unwrap();
    assert!(bytes.starts_with(&[0x7e]), "unknown server should fail");
    let lines = audit_lines(&path);
    let fail = lines
        .iter()
        .find(|l| l.contains("\"event_name\":\"TGS_REQ\"") && l.contains("\"event_success\":false"))
        .unwrap_or_else(|| panic!("no TGS fail in {lines:?}"));
    assert_eq!(
        json_field(fail, "stage"),
        Some(SRVC_PRINC.to_string()).as_deref(),
        "{fail}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Default)]
struct Seen(Mutex<Vec<(bool, AuditState)>>);

impl KdcAudit for Seen {
    fn as_req(&self, success: bool, state: &AuditState) {
        self.0.lock().unwrap().push((success, state.clone()));
    }
    fn tgs_req(&self, success: bool, state: &AuditState) {
        self.0.lock().unwrap().push((success, state.clone()));
    }
}

#[test]
fn a_refusal_carries_its_code_peer_and_ticket_client() {
    let (mut store, _) = bootstrap_documented().unwrap();
    let seen = Arc::new(Seen::default());
    store.policy.plugins.register_audit(seen.clone());
    let peer = HostAddress {
        addr_type: HostAddress::ADDRTYPE_INET,
        address: vec![192, 0, 2, 7].into(),
    };
    let send = |req: Vec<u8>| {
        krb5_kdc::handle_request_from(&store, &req, Some(&peer)).unwrap();
        std::mem::take(&mut *seen.0.lock().unwrap())
    };
    let wrong = store.krbtgt().unwrap().best_key().unwrap().key.clone();
    let pa = Some(vec![pa_enc_timestamp(&wrong).unwrap()]);
    let wire = encode(&as_req(user(), TEST_REALM, 2011, pa).unwrap()).unwrap();
    let mut got = Vec::new();
    let logged = krb5_kdc::testrealm::errors_logged(|| got = send(wire));
    assert_eq!(
        logged,
        Vec::<String>::new(),
        "a wrong password is the peer's: no ERROR"
    );
    let [(true, seed), (false, last)] = got.as_slice() else {
        panic!("{got:?}")
    };
    assert_eq!((&seed.req_id, seed.error_code), (&last.req_id, None));
    assert_eq!(last.error_code, Some(err::PREAUTH_FAILED));
    assert_eq!(
        (last.cl_addr.as_ref(), last.ticket_client.as_ref()),
        (Some(&peer), None)
    );

    let tgt = issue_tgt(&store, TEST_USER, 2012);
    let nosuch = PrincipalName::new(PrincipalName::NT_SRV_HST, ["host", "nosuch.kerber.test"]);
    let (ticket, session) = (tgt.rep.0.ticket.clone(), &tgt.session_key);
    let tgs = tgs_req(
        ticket.clone(),
        session,
        TEST_REALM,
        &user(),
        nosuch,
        TEST_REALM,
        2013,
    );
    let renew = TgsReqBuilder::new(
        ticket,
        session,
        TEST_REALM,
        &user(),
        PrincipalName::krbtgt(TEST_REALM),
        TEST_REALM,
        2014,
    )
    .options(KdcOptions::forwardable().with_bit(flag_bit::RENEW, true));
    for (req, code) in [
        (encode(&tgs.unwrap()), err::S_PRINCIPAL_UNKNOWN),
        (encode(&renew.build().unwrap()), err::BADOPTION),
    ] {
        let got = send(req.unwrap());
        let [(true, seed), (false, last)] = got.as_slice() else {
            panic!("{got:?}")
        };
        assert_eq!((seed.error_code, last.error_code), (None, Some(code)));
        assert_eq!(last.ticket_client.as_ref(), Some(&user()));
        assert_eq!(last.ticket_client_realm.as_deref(), Some(TEST_REALM));
        assert_eq!((last.cl_addr.as_ref(), last.tkt_renewed), (Some(&peer), 0));
    }
}
