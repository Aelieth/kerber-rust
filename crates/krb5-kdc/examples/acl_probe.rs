use std::collections::HashMap;
use std::process::ExitCode;

use krb5_kdc::{Acl, AdminOp};

const USAGE: &str = "usage: acl_probe located --file F --realm R [--fname N]
       acl_probe check_all --file F --realm R
       acl_probe deciding --file F --realm R --actor A --target T|- --op LETTER";

fn op(letter: &str) -> Option<AdminOp> {
    Some(match letter {
        "a" => AdminOp::Create,
        "d" => AdminOp::Delete,
        "i" => AdminOp::Inquire,
        "e" => AdminOp::Extract,
        "c" => AdminOp::ChangePassword,
        "m" => AdminOp::Modify,
        "s" => AdminOp::SetKey,
        "l" => AdminOp::List,
        "p" => AdminOp::Propagate,
        _ => return None,
    })
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((what, rest)) = args.split_first() else {
        return usage();
    };
    let flags: HashMap<&str, &str> = rest
        .chunks(2)
        .filter_map(|kv| match kv {
            [k, v] => Some((k.strip_prefix("--")?, v.as_str())),
            _ => None,
        })
        .collect();
    let (Some(&file), Some(&realm)) = (flags.get("file"), flags.get("realm")) else {
        return usage();
    };
    let bytes = match std::fs::read(file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{file}: {e}");
            return ExitCode::from(2);
        }
    };
    match what.as_str() {
        "located" => {
            let fname = flags.get("fname").copied().unwrap_or("");
            match Acl::parse_located(&bytes, realm, fname) {
                Ok(_) => println!("ok"),
                Err(e) => {
                    println!("{}", e.located(fname));
                    return ExitCode::FAILURE;
                }
            }
        }
        "check_all" => {
            for e in Acl::check_all(&bytes, realm) {
                println!("{} {} {}", e.lineno(), e.last_lineno(), e.located(""));
            }
        }
        "deciding" => {
            let want = flags.get("op").and_then(|l| op(l));
            let (Some(&actor), Some(&target), Some(want)) =
                (flags.get("actor"), flags.get("target"), want)
            else {
                return usage();
            };
            let acl = match Acl::parse_located(&bytes, realm, "") {
                Ok(acl) => acl,
                Err(e) => {
                    eprintln!("{}", e.located(""));
                    return ExitCode::FAILURE;
                }
            };
            let target = (target != "-").then_some(target);
            let yes = acl.deciding(actor, target).is_some_and(|e| e.permits(want));
            println!("{}", if yes { "yes" } else { "no" });
        }
        _ => return usage(),
    }
    ExitCode::SUCCESS
}
