//! FortiGate SSL VPN sign-in, as the user, the way the web portal and FortiClient do it:
//!
//! ```text
//!   POST https://<gw>:<port>/remote/logincheck   username=<U>&credential=<P>&realm=<R>&ajax=1&just_logged_in=1
//!   -> Set-Cookie: SVPNCOOKIE=<cookie>                       signed in (password only, or an approved MFA push)
//!   -> 200 "ret=2,...,tokeninfo=...,chal_msg=<prompt>"        a code is needed: post username, code and the fields
//!                                                             reqid, polid, grp, portal, peer, magic back
//!   -> 405                                                    refused: wrong password, or MFA denied or timed out
//! ```
//!
//! With RADIUS MFA push (JumpCloud Protect and the like) the FortiGate holds the first answer until the push is
//! approved, so it's read with a long timeout. The tunnel itself is openconnect's (openconnect.rs): it gets the cookie
//! and the gateway's public-key pin from here, never the password.

use crate::net::{Host, Port, Realm, Secret, SessionCookie, SpkiPin, Username};
use crate::saml::{Waited, in_background};
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

/// How long the FortiGate may hold the answer: its RADIUS server waits for the push approval.
pub const MFA_WAIT: Duration = Duration::from_secs(120);
/// Code prompts in a row before giving up (RADIUS may chain challenges, but not forever).
const MAX_CHALLENGES: usize = 5;
/// The challenge fields the FortiGate expects back with the code.
const CHALLENGE_FIELDS: [&str; 6] = ["reqid", "polid", "grp", "portal", "peer", "magic"];

type Log = Arc<dyn Fn(String) + Send + Sync>;

pub struct LoginParams {
    pub host: Host,
    pub port: Port,
    pub realm: Option<Realm>,
    pub username: Username,
    pub password: Secret,
    pub verify_cert: bool,
}

/// A signed-in session: what openconnect needs for the tunnel.
pub struct Login {
    pub cookie: SessionCookie,
    pub pin: SpkiPin,
}

/// What the FortiGate answered to a login post.
#[derive(Debug, PartialEq)]
enum Outcome {
    SignedIn(SessionCookie),
    /// RADIUS challenge: post a code with these fields
    Challenge {
        prompt: String,
        fields: Vec<(String, String)>,
    },
    Refused,
    /// a 2FA web form (HTTP 401), which only a browser can fill in
    WebForm,
    /// the status line and the start of the body
    Unexpected(String, String),
}

/// Sign in. `on_wait` is called before each sign-in request, whose answer can take up to `MFA_WAIT` if the
/// FortiGate waits for an MFA push (Archway can't tell whether it does); `ask_code` asks the user for a code (None:
/// cancelled). Err("") when cancelled.
pub fn login(
    p: &LoginParams,
    cancel: &AtomicBool,
    on_wait: &dyn Fn(),
    ask_code: &dyn Fn(&str) -> Option<String>,
    log: Log,
) -> Result<Login, String> {
    let realm = p
        .realm
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let mut body = form(&[
        ("username", p.username.to_string().as_str()),
        ("credential", p.password.expose()),
        ("realm", &realm),
        ("ajax", "1"),
        ("just_logged_in", "1"),
    ]);
    let mut pin = None;
    for _ in 0..=MAX_CHALLENGES {
        log(format!(
            "SSL VPN: signing in to {}:{} as {}",
            p.host, p.port, p.username
        ));
        on_wait();
        let reply = post(p, std::mem::take(&mut body), cancel, log.clone())?;
        let seen = spki_pin(&reply.leaf)?;
        // every round must reach the same gateway, or the cookie could be another server's
        if *pin.get_or_insert(seen) != seen {
            return Err(changed_certificate());
        }
        match outcome(&reply.head, &reply.body) {
            Outcome::SignedIn(cookie) => {
                log("SSL VPN: signed in".into());
                return Ok(Login { cookie, pin: seen });
            }
            Outcome::Challenge { prompt, fields } => {
                log(format!("SSL VPN: the FortiGate asks for a code: {prompt}"));
                let Some(code) = ask_code(&prompt) else {
                    return Err(String::new());
                };
                body = challenge_answer(&p.username, &code, &realm, &fields);
            }
            Outcome::Refused => return Err(refused()),
            Outcome::WebForm => return Err(web_form()),
            Outcome::Unexpected(status, body) => return Err(unexpected(&status, &body)),
        }
    }
    Err(crate::diag(
        "error",
        "the FortiGate kept asking for codes",
        &format!("it asked {} times in a row", MAX_CHALLENGES + 1),
        "check the codes and connect again; the log has the prompts",
    ))
}

/// One login post, cancellable while the FortiGate waits for the MFA approval.
fn post(
    p: &LoginParams,
    body: String,
    cancel: &AtomicBool,
    log: Log,
) -> Result<crate::tls::Reply, String> {
    let (host, port, verify) = (p.host.to_string(), p.port.get(), p.verify_cert);
    let r = in_background(cancel, move || {
        crate::tls::https_post_waiting(
            &host,
            port,
            "/remote/logincheck",
            &[
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("User-Agent", "Mozilla/5.0 SV1"),
            ],
            body.as_bytes(),
            verify,
            MFA_WAIT,
            log,
        )
    });
    match r {
        Ok(r) => r.map_err(|e| unreachable(p, &e)),
        Err(Waited::Cancelled) => Err(String::new()),
        Err(Waited::Gone) => Err("the sign-in stopped unexpectedly".into()),
    }
}

/// Read the FortiGate's answer.
fn outcome(head: &str, body: &[u8]) -> Outcome {
    if let Some(c) = set_cookie(head, "SVPNCOOKIE")
        && let Ok(cookie) = SessionCookie::try_from(c)
    {
        return Outcome::SignedIn(cookie);
    }
    let status = head.lines().next().unwrap_or("").to_string();
    let code = status.split_whitespace().nth(1).unwrap_or("");
    let text = String::from_utf8_lossy(body);
    match code {
        "200" if text.starts_with("ret=") && text.contains(",tokeninfo=") => {
            let pairs = csv_pairs(text.trim());
            let get = |k: &str| pairs.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
            Outcome::Challenge {
                prompt: get("chal_msg")
                    .filter(|m| !m.is_empty())
                    .unwrap_or_else(|| "Enter the code".into()),
                fields: CHALLENGE_FIELDS
                    .iter()
                    .filter_map(|k| get(k).map(|v| (k.to_string(), v)))
                    .collect(),
            }
        }
        "405" => Outcome::Refused,
        // some FortiOS versions answer a refused login with 200 and ret=0
        "200" if text.starts_with("ret=0") => Outcome::Refused,
        "401" => Outcome::WebForm,
        _ => Outcome::Unexpected(status, snippet(&text)),
    }
}

/// The post that answers a challenge: the code, with the challenge's fields as the FortiGate sent them.
fn challenge_answer(
    user: &Username,
    code: &str,
    realm: &str,
    fields: &[(String, String)],
) -> String {
    let mut pairs = vec![
        ("username", user.to_string()),
        ("code", code.trim().to_string()),
        ("realm", realm.to_string()),
    ];
    pairs.extend(fields.iter().map(|(k, v)| (k.as_str(), v.clone())));
    let refs: Vec<(&str, &str)> = pairs.iter().map(|(k, v)| (*k, v.as_str())).collect();
    form(&refs)
}

/// An `application/x-www-form-urlencoded` body.
fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", utf8_percent_encode(v, NON_ALPHANUMERIC)))
        .collect::<Vec<_>>()
        .join("&")
}

/// `k=v,k=v` as the FortiGate writes its login answers; a value runs to the next comma.
fn csv_pairs(s: &str) -> Vec<(String, String)> {
    s.split(',')
        .filter_map(|kv| kv.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.to_string()))
        .collect()
}

/// The value of cookie `name` in the response headers, if it's set to something.
fn set_cookie(head: &str, name: &str) -> Option<String> {
    head.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| k.trim().eq_ignore_ascii_case("set-cookie"))
        .filter_map(|(_, v)| v.split(';').next()?.trim().split_once('='))
        .find(|(k, v)| *k == name && !v.is_empty())
        .map(|(_, v)| v.to_string())
}

/// The pin of the certificate's public key.
fn spki_pin(der: &[u8]) -> Result<SpkiPin, String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("the FortiGate's certificate can't be read: {e}"))?;
    let digest = ring::digest::digest(&ring::digest::SHA256, cert.tbs_certificate.subject_pki.raw);
    Ok(SpkiPin(
        digest.as_ref().try_into().expect("SHA-256 is 32 bytes"),
    ))
}

fn refused() -> String {
    crate::diag(
        "error",
        "the FortiGate refused the sign-in",
        "the username or password is wrong, or the MFA request was denied or not approved in time",
        "check them under Sign-in, then connect again; approve the MFA request if one arrives",
    )
}

fn web_form() -> String {
    crate::diag(
        "error",
        "the FortiGate asks for a second factor on a web page",
        "it answered with a sign-in form (HTTP 401), which Archway can't fill in",
        "ask your administrator for MFA by push or by code prompt for this VPN",
    )
}

fn unexpected(status: &str, body: &str) -> String {
    let note = match body {
        "" => format!("it answered {status:?} with an empty body"),
        b => format!("it answered {status:?}: {b:?}"),
    };
    crate::diag(
        "error",
        "the FortiGate's answer to the sign-in wasn't understood",
        &note,
        "check that SSL VPN tunnel mode is on for this FortiGate and port; FortiOS 7.6.3 and newer removed it",
    )
}

/// The start of a body, on one line, for an error note. A sign-in answer carries no cookie values in its body.
fn snippet(text: &str) -> String {
    const MAX: usize = 160;
    let flat: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    match flat.char_indices().nth(MAX) {
        Some((i, _)) => format!("{}…", &flat[..i]),
        None => flat,
    }
}

fn changed_certificate() -> String {
    crate::diag(
        "error",
        "the FortiGate's certificate changed during the sign-in",
        "another server may be answering in its place",
        "connect again; if it happens again, check the network you're on",
    )
}

fn unreachable(p: &LoginParams, e: &str) -> String {
    let note = if e.contains("timed out")
        || e.contains("WouldBlock")
        || e.contains("Resource temporarily")
    {
        format!(
            "no answer within {}s; if your sign-in uses MFA by push, the request may not have been approved",
            MFA_WAIT.as_secs()
        )
    } else {
        e.to_string()
    };
    crate::diag(
        "error",
        &format!("the sign-in to {}:{} failed", p.host, p.port),
        &note,
        "check the gateway address and port; approve the MFA request if one arrives",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = "HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=; path=/\r\nSet-Cookie: SVPNCOOKIE=AbC123==; path=/; secure; httponly\r\n";

    #[test]
    fn a_session_cookie_signs_in() {
        let want = SessionCookie::try_from("AbC123==".to_string()).unwrap();
        assert_eq!(
            outcome(OK, b"ret=1,redir=/remote/fortisslvpn_xml"),
            Outcome::SignedIn(want)
        );
        assert_eq!(
            outcome(
                "HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=; path=/\r\n",
                b"ret=0"
            ),
            Outcome::Refused,
            "an emptied cookie isn't a session"
        );
    }

    #[test]
    fn a_code_challenge_keeps_its_fields_and_prompt() {
        let body = b"ret=2,reqid=12345,polid=1-1-90,grp=vpn-users,portal=full,peer=x,magic=1-90,tokeninfo=,chal_msg=Enter your JumpCloud code\n";
        let o = outcome("HTTP/1.1 200 OK\r\n", body);
        let Outcome::Challenge { prompt, fields } = o else {
            panic!("{o:?}")
        };
        assert_eq!(prompt, "Enter your JumpCloud code");
        assert_eq!(
            fields.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
            CHALLENGE_FIELDS,
            "magic last, as the FortiGate expects"
        );
        let user: Username = "jane@example.com".parse().unwrap();
        assert_eq!(
            challenge_answer(&user, " 123456 ", "", &fields),
            "username=jane%40example%2Ecom&code=123456&realm=&reqid=12345&polid=1%2D1%2D90&grp=vpn%2Dusers&portal=full&peer=x&magic=1%2D90"
        );
    }

    #[test]
    fn refusals_and_other_answers() {
        assert_eq!(
            outcome("HTTP/1.1 405 Method Not Allowed\r\n", b""),
            Outcome::Refused
        );
        assert_eq!(
            outcome("HTTP/1.1 401 Unauthorized\r\n", b"<html>"),
            Outcome::WebForm
        );
        assert_eq!(
            outcome("HTTP/1.1 404 Not Found\r\n", b""),
            Outcome::Unexpected("HTTP/1.1 404 Not Found".into(), String::new())
        );
        assert_eq!(
            outcome("HTTP/1.1 200 OK\r\n", b"<html>portal</html>"),
            Outcome::Unexpected("HTTP/1.1 200 OK".into(), "<html>portal</html>".into())
        );
    }

    #[test]
    fn a_snippet_is_one_short_line() {
        assert_eq!(snippet("  ret=1,\r\n redir=/x \t"), "ret=1, redir=/x");
        let long = snippet(&"a".repeat(500));
        assert_eq!(long.chars().count(), 161);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn the_password_is_form_encoded() {
        assert_eq!(
            form(&[("username", "a b"), ("credential", "p&w=1%"), ("realm", "")]),
            "username=a%20b&credential=p%26w%3D1%25&realm="
        );
    }

    #[test]
    fn cookies_are_found_by_exact_name() {
        let head = "HTTP/1.1 200 OK\r\nset-cookie: SVPNCOOKIEX=nope\r\nSet-Cookie:SVPNCOOKIE=yes;path=/\r\n";
        assert_eq!(set_cookie(head, "SVPNCOOKIE").as_deref(), Some("yes"));
        assert_eq!(set_cookie("HTTP/1.1 200 OK\r\n", "SVPNCOOKIE"), None);
    }
}
