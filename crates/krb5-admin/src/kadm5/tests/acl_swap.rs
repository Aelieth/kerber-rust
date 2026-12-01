//! The live ACL swap.

use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::{Arc, RwLock, mpsc};

use krb5_asn1::encode;
use krb5_kdc::kadm5_mask as mask;
use krb5_kdc::principals::kadmin_changepw;
use krb5_kdc::testrealm::{TEST_REALM, bootstrap_documented, documented_kiprop};
use krb5_protocol::{
    TicketTimes, as_req_sname, build_ap_req, build_krb_priv_with_seq, pa_enc_timestamp,
};
use krb5_types::{ChangePasswdData, KerberosTime, ascii};

use super::*;
use crate::kadm5::{AclSlot, AdminTicket as Tkt, AuthFlavours, Kadm5AuthConfig, Kadm5Client};
use crate::kadm5::{PrincView, snapshot};
use crate::{Kadmind, KadmindConfig, KlogAdmin, Listeners, ServeLimits, Services, Shutdown};

const ALLOW: &str = "admin@KERBER.TEST *\nkiprop/*@KERBER.TEST p\nuser@KERBER.TEST c admin\n";
const RESTRICT: &str = "admin@KERBER.TEST admi *@KERBER.TEST -maxlife 1h\n";
const DENY: &str = "nobody@KERBER.TEST *\n";

fn acl(text: &str) -> Acl {
    Acl::parse_with_realm(text, TEST_REALM).unwrap()
}

fn name(s: &str) -> PrincipalName {
    PrincipalName::new(PrincipalName::NT_PRINCIPAL, [s])
}

fn tkt(store: &SharedStore, who: &PrincipalName, service: PrincipalName) -> Tkt {
    let g = store.read().unwrap();
    let key = g.get_name(who).unwrap().best_key().unwrap().key.clone();
    let pa = Some(vec![pa_enc_timestamp(&key).unwrap()]);
    let etypes = vec![key.etype().to_iana()];
    let req = as_req_sname(who.clone(), TEST_REALM, 7, pa, service, etypes).unwrap();
    let out = krb5_kdc::issue_as(&*g, &req).unwrap();
    let now = KerberosTime::now();
    let endtime = now.add_hours(1).unwrap();
    Tkt {
        ticket: out.rep.0.ticket.clone(),
        session: out.session_key,
        crealm: ascii(TEST_REALM),
        cname: who.clone(),
        times: TicketTimes {
            authtime: now,
            starttime: None,
            endtime,
        },
    }
}

type Served = (
    SharedStore,
    SocketAddr,
    SocketAddr,
    Option<AclSlot>,
    Shutdown,
);

fn serve(text: &str, krb5_conf: &str) -> (Served, std::thread::JoinHandle<()>) {
    krb5_config::isolate_test_krb5();
    let store = krb5_kdc::shared_dump(bootstrap_documented().unwrap().0);
    seed_master_key(&store);
    let ulog = krb5_kdc::Ulog::memory(1000).unwrap();
    store
        .write()
        .unwrap()
        .set_ulog(ulog, krb5_kdc::IpropRole::Primary);
    let profile = krb5_config::ProfileSet::from_text(TEST_REALM, krb5_conf, None).unwrap();
    let cfg = KadmindConfig {
        profile: Arc::new(profile),
        services: Services::DAEMON,
        listen: krb5_config::KadmindListen::for_realm(None, TEST_REALM, None),
        limits: ServeLimits::default(),
        acl: acl(text),
        auth_modules: Vec::new(),
        log: Arc::new(KlogAdmin),
        pwqual: Vec::new(),
        hooks: Vec::new(),
        iprop: None,
    };
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let rpc = TcpListener::bind("127.0.0.1:0").unwrap();
    let (u, r) = (udp.local_addr().unwrap(), rpc.local_addr().unwrap());
    let (stop, held) = (Shutdown::new(), Arc::clone(&store));
    let (tx, rx) = mpsc::channel();
    let ours = stop.clone();
    let thread = std::thread::spawn(move || {
        let mut kadmind = Kadmind::new(held, cfg).unwrap();
        tx.send(kadmind.acl_slot()).unwrap();
        let listeners = Listeners::from_sockets(vec![udp], Vec::new(), vec![rpc], Programs::BOTH);
        kadmind.serve(&listeners, &ours).unwrap();
    });
    ((store, u, r, rx.recv().unwrap(), stop), thread)
}

fn session(store: &SharedStore, rpc: SocketAddr) -> Kadm5Client {
    let t = tkt(store, &name("admin"), krb5_kdc::principals::kadmin_admin());
    let flavours = AuthFlavours {
        old_auth_gssapi: false,
        no_fallback: true,
    };
    Kadm5Client::open("127.0.0.1", rpc.port(), &t, flavours).unwrap()
}

fn iprop_denied(store: &SharedStore, rpc: SocketAddr) -> bool {
    let t = tkt(store, &documented_kiprop(), documented_kiprop());
    let stream = TcpStream::connect(rpc).unwrap();
    let mut c = IpropClient::establish(stream, t.ticket, &t.session, &t.crealm, &t.cname, &t.times)
        .unwrap();
    let reply = c.get_updates(krb5_kdc::UlogLast::default()).unwrap();
    reply.status == krb5_kdc::IPROP_PERM_DENIED
}

fn kpasswd_set_admin(store: &SharedStore, udp: SocketAddr) -> bool {
    let kvno = || {
        store
            .read()
            .unwrap()
            .get_name(&name("admin"))
            .unwrap()
            .best_key()
            .unwrap()
            .kvno
    };
    let before = kvno();
    let t = tkt(store, &name("user"), kadmin_changepw());
    let ap = build_ap_req(t.ticket, &t.session, &t.crealm, &t.cname).unwrap();
    let cpw = ChangePasswdData {
        newpasswd: b"swap-new-admin-pass".to_vec().into(),
        targname: name("admin"),
        targrealm: ascii(TEST_REALM),
    };
    let msg = build_krb_priv_with_seq(&t.session, &encode(&cpw).unwrap(), None).unwrap();
    let (ap, msg) = (encode(&ap).unwrap(), encode(&msg).unwrap());
    let mut req = u16::try_from(6 + ap.len() + msg.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    req.extend_from_slice(&0xff80u16.to_be_bytes());
    req.extend_from_slice(&u16::try_from(ap.len()).unwrap().to_be_bytes());
    req.extend([ap, msg].concat());
    crate::kpasswd_udp_exchange_to(udp, &req).unwrap();
    kvno() != before
}

fn create(s: &mut Kadm5Client, who: &str, max_life: u32) -> Result<(), u32> {
    let rec = PrincView {
        principal: format!("{who}@{TEST_REALM}"),
        max_life,
        ..PrincView::default()
    };
    s.create_principal(
        &rec,
        mask::PRINCIPAL | mask::MAX_LIFE,
        &[],
        Some(b"swap-pass"),
    )
}

#[test]
fn a_session_opened_before_replace_reads_the_new_acl_at_its_next_call() {
    let ((store, udp, rpc, slot, stop), thread) = serve(DENY, "");
    let slot = slot.unwrap();
    let get = |s: &mut Kadm5Client, who: &str| {
        s.get_principal(&format!("{who}@{TEST_REALM}"), 0x0043_ffff)
    };
    let mut s = session(&store, rpc);
    let user_rec = PrincView {
        principal: format!("user@{TEST_REALM}"),
        max_life: 36_000,
        ..PrincView::default()
    };
    assert!(get(&mut s, "user").is_err() && create(&mut s, "n1", 0).is_err());
    assert!(s.modify_principal(&user_rec, mask::MAX_LIFE).is_err());
    assert!(iprop_denied(&store, rpc) && !kpasswd_set_admin(&store, udp));

    slot.replace(acl(ALLOW));
    assert_eq!(*slot.current(), acl(ALLOW));
    let mut user = get(&mut s, "user").unwrap();
    user.max_life = 60;
    s.modify_principal(&user, mask::MAX_LIFE).unwrap();
    create(&mut s, "n1", 0).unwrap();
    s.rename_principal(&format!("n1@{TEST_REALM}"), &format!("n2@{TEST_REALM}"))
        .unwrap();
    s.create_alias(&format!("a1@{TEST_REALM}"), &format!("n2@{TEST_REALM}"))
        .unwrap();
    assert!(!iprop_denied(&store, rpc) && kpasswd_set_admin(&store, udp));

    let mut s2 = session(&store, rpc);
    slot.replace(acl(RESTRICT));
    create(&mut s2, "n3", 36_000).unwrap();
    assert_eq!(get(&mut s2, "n3").unwrap().max_life, 3600);
    s2.modify_principal(&user_rec, mask::MAX_LIFE).unwrap();
    assert_eq!(get(&mut s2, "user").unwrap().max_life, 3600);
    assert!(
        s2.rename_principal(&format!("n3@{TEST_REALM}"), &format!("n4@{TEST_REALM}"))
            .is_err()
    );
    assert!(
        s2.create_alias(&format!("a2@{TEST_REALM}"), &format!("n3@{TEST_REALM}"))
            .is_err()
    );

    slot.replace(acl(DENY));
    assert!(get(&mut s2, "n3").is_err() && get(&mut s, "user").is_err());
    assert!(s2.modify_principal(&user_rec, mask::MAX_LIFE).is_err());
    assert!(iprop_denied(&store, rpc) && !kpasswd_set_admin(&store, udp));
    stop.trigger();
    thread.join().unwrap();

    let cell = Arc::new(RwLock::new(Arc::new(Kadm5AuthConfig::from_acl(acl(DENY)))));
    let only_self = "[plugins]\n kadm5_auth = {\n  enable_only = self\n }\n";
    let ((_, _, _, none, stop), thread) = serve(ALLOW, only_self);
    assert!(none.is_none());
    stop.trigger();
    thread.join().unwrap();
    let (admin, realm) = (name("admin"), TEST_REALM.as_bytes());
    let cpw_name = || {
        snapshot(&cell)
            .stack()
            .cpw_name("user@KERBER.TEST", &admin, realm)
    };
    assert!(!cpw_name());
    AclSlot::of(&cell).unwrap().replace(acl(ALLOW));
    assert!(cpw_name());
}
