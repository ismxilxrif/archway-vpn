//! FortiGate SSL VPN (tunnel mode). Connecting signs in as the user (fortilogin.rs: username, password, then the
//! FortiGate's MFA push or code prompt), then hands the session cookie and the gateway's public-key pin to the
//! privileged backend, which runs openconnect for the tunnel (openconnect.rs). The password never leaves this process.
//!
//! FortiOS 7.6.3 removed SSL VPN tunnel mode: this is for FortiGates on older releases.

use crate::backend::{Event, Shared};
use crate::config::{Auth, Config, Network, RouteMode};
use crate::fortilogin::{LoginParams, login};
use crate::net::{Host, Port, Realm, Secret};
use crate::protocol::{BackendEvent, Request, Routes, SslRequest};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use vec1::Vec1;

/// A FortiGate SSL VPN connection's settings (`Kind::FortiGateSsl`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct FortiSsl {
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::config::empty_as_none"
    )]
    pub gateway: Option<Host>,
    /// the SSL VPN port (`config vpn ssl settings` → `port`)
    pub port: Port,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::config::empty_as_none"
    )]
    pub realm: Option<Realm>,
    /// check the gateway's certificate against the system CAs at sign-in; the tunnel then accepts only that key
    pub verify_cert: bool,
    /// UDP (DTLS) when the FortiGate offers it
    pub dtls: bool,
    /// username and password (`mode` isn't used: the FortiGate always asks for both)
    pub auth: Auth,
    pub network: Network,
}

impl Default for FortiSsl {
    fn default() -> Self {
        Self {
            gateway: None,
            port: Port::new(443).expect("nonzero"),
            realm: None,
            verify_cert: true,
            dtls: true,
            auth: Auth::default(),
            network: Network::default(),
        }
    }
}

impl FortiSsl {
    /// `host`, or `host:port` off the default port; empty without a gateway.
    pub fn gateway_text(&self) -> String {
        match (&self.gateway, self.port.get()) {
            (None, _) => String::new(),
            (Some(g), 443) => g.to_string(),
            (Some(g), p) => format!("{g}:{p}"),
        }
    }
}

/// "error: can't connect without {what}", as backend.rs words it.
fn missing(what: &str, why: &str, help: &str) -> String {
    crate::diag("error", &format!("can't connect without {what}"), why, help)
}

/// What the sign-in needs, or why the connection can't start; checked before anything is sent.
fn login_params(f: &FortiSsl) -> Result<LoginParams, String> {
    let credentials = || {
        missing(
            "a username and password",
            "the FortiGate checks them before it sends the MFA request",
            "enter them under Sign-in",
        )
    };
    Ok(LoginParams {
        host: f.gateway.clone().ok_or_else(|| {
            missing(
                "a remote gateway",
                "it's the FortiGate's address",
                "enter it under Connection → Remote Gateway",
            )
        })?,
        port: f.port,
        realm: f.realm.clone(),
        username: f.auth.username.clone().ok_or_else(credentials)?,
        password: Secret::new(f.auth.password.clone()).map_err(|_| credentials())?,
        verify_cert: f.verify_cert,
    })
}

fn routes(n: &Network) -> Result<Routes, String> {
    Ok(match n.route_mode {
        RouteMode::Gateway => Routes::Gateway,
        RouteMode::Full => Routes::Full,
        RouteMode::Custom => {
            Routes::Custom(Vec1::try_from_vec(n.custom_routes.clone()).map_err(|_| {
                missing(
                    "a network to route",
                    "routing is set to only listed networks, and the list is empty",
                    "enter one under Network, or choose another routing option",
                )
            })?)
        }
    })
}

/// The backend request for a signed-in session.
fn request(cfg: &Config, f: &FortiSsl, l: crate::fortilogin::Login) -> Result<SslRequest, String> {
    Ok(SslRequest {
        gateway: login_params(f)?.host,
        port: f.port,
        cookie: l.cookie,
        pin: l.pin,
        dtls: f.dtls,
        ifname: f.network.ifname.clone(),
        mtu: f.network.mtu,
        routes: routes(&f.network)?,
        block_ipv6: f.network.block_ipv6,
        set_dns: f.network.set_dns,
        verbose: cfg.verbose,
    })
}

/// Connect: sign in here, then the tunnel as root (pkexec, openconnect). Returns when the session is over.
pub fn run(
    cfg: &Config,
    f: &FortiSsl,
    shared: &Arc<Mutex<Shared>>,
    cancel: &Arc<AtomicBool>,
    send: Arc<dyn Fn(Event) + Send + Sync>,
) -> Result<(), String> {
    if crate::openconnect::binary().is_none() {
        return Err(crate::openconnect::install_hint());
    }
    let params = login_params(f)?;
    routes(&f.network)?;
    let s2 = send.clone();
    let log: Arc<dyn Fn(String) + Send + Sync> = Arc::new(move |m| s2(Event::Log(m)));
    let signed_in = login(
        &params,
        cancel,
        &|| send(Event::Backend(BackendEvent::MfaWait)),
        &|prompt| crate::backend::ask_code(shared, cancel, &*send, prompt),
        log,
    );
    let session = match signed_in {
        Err(e) if cancel.load(Ordering::SeqCst) || e.is_empty() => return Ok(()),
        r => r?,
    };
    let req = Request::FortiSsl(request(cfg, f, session)?);
    crate::backend::run_backend(&req, shared, cancel, send)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Profile, Vpn, parse_profile, profile_text};

    fn ssl() -> FortiSsl {
        let mut f = FortiSsl {
            gateway: Some("vpn.example.com".parse().unwrap()),
            ..FortiSsl::default()
        };
        f.auth.username = Some("jane".parse().unwrap());
        f.auth.password = "pw".into();
        f
    }

    #[test]
    fn files_hold_only_what_differs_from_the_defaults() {
        let mut p = Profile::new(Vpn::FortiSsl(ssl()));
        assert_eq!(
            profile_text(&p),
            "type = \"fortigate-ssl\"\ngateway = \"vpn.example.com\"\n\n[auth]\nusername = \"jane\"\n"
        );
        if let Vpn::FortiSsl(f) = &mut p.vpn {
            f.port = Port::new(10443).unwrap();
            f.realm = Some("staff".parse().unwrap());
            f.dtls = false;
            f.network.route_mode = RouteMode::Full;
        }
        let back = parse_profile(&profile_text(&p)).unwrap();
        let (Vpn::FortiSsl(a), Vpn::FortiSsl(b)) = (&back.vpn, &p.vpn) else {
            panic!("{:?}", back.vpn)
        };
        assert_eq!(a.auth.username, b.auth.username);
        assert_eq!((a.port, &a.realm, a.dtls), (b.port, &b.realm, b.dtls));
        assert_eq!(a.network, b.network);
        assert!(
            a.auth.password.is_empty(),
            "the password stays out of the file"
        );
        assert_eq!(back.gateway_text(), "vpn.example.com:10443");
    }

    #[test]
    fn nothing_is_sent_without_gateway_or_credentials() {
        assert!(login_params(&ssl()).is_ok());
        let mut f = ssl();
        f.gateway = None;
        assert!(login_params(&f).err().unwrap().contains("a remote gateway"));
        let mut f = ssl();
        f.auth.password.clear();
        assert!(
            login_params(&f)
                .err()
                .unwrap()
                .contains("a username and password")
        );
        let mut f = ssl();
        f.network.route_mode = RouteMode::Custom;
        assert!(
            routes(&f.network)
                .unwrap_err()
                .contains("a network to route")
        );
    }
}
