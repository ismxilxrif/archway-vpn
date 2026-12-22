//! openconnect's `--script` is this program again (`archway-vpn --openconnect-script`). It runs as the user, like
//! openconnect, and configures nothing: it writes the settings openconnect put in its environment as one JSON line to
//! the pipe the backend left open as `REPORT_FD`. The backend, still root, checks every value (`parse`) and sets up
//! the address, routes and DNS itself.

use crate::net::{DnsName, Ipv4Net};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::Ipv4Addr;
use std::os::fd::FromRawFd;

pub const SCRIPT_ARG: &str = "--openconnect-script";
/// The variable naming the report pipe's descriptor in openconnect's (and so the script's) environment.
pub const FD_VAR: &str = "ARCHWAY_REPORT_FD";
/// The descriptor the backend puts the pipe on in openconnect.
pub const REPORT_FD: i32 = 3;
/// Most split networks taken from one report. FortiGates push one network per address object, so a few hundred is
/// normal.
const MAX_SPLIT: usize = 4096;
/// Longest report line read: room for `MAX_SPLIT` networks at about 70 bytes each.
pub const MAX_LINE: usize = 1024 * 1024;

/// The variables the backend reads (openconnect's vpnc-script interface).
const KEYS: [&str; 8] = [
    "reason",
    "VPNGATEWAY",
    "INTERNAL_IP4_ADDRESS",
    "INTERNAL_IP4_DNS",
    "INTERNAL_IP4_MTU",
    "CISCO_DEF_DOMAIN",
    "CISCO_SPLIT_INC",
    "CISCO_SPLIT_EXC",
];

/// Why openconnect ran the script.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Reason {
    PreInit,
    Connect,
    Disconnect,
    AttemptReconnect,
    Reconnect,
}

/// What the FortiGate assigned, checked.
#[derive(Clone, Debug, PartialEq)]
pub struct Pushed {
    pub gateway: Ipv4Addr,
    pub vip: Ipv4Addr,
    pub dns: Vec<Ipv4Addr>,
    pub search: Vec<DnsName>,
    /// split-include networks; empty: everything
    pub split: Vec<Ipv4Net>,
    pub mtu: Option<u16>,
    /// split-exclude networks were pushed (not supported: they're ignored)
    pub excludes: bool,
}

/// `archway-vpn --openconnect-script`: report the environment, then exit. 0 even when the report can't be written:
/// openconnect would only log a failure, the backend notices the missing report.
pub fn script_main() -> i32 {
    let Some(fd) = std::env::var(FD_VAR)
        .ok()
        .and_then(|v| v.parse::<i32>().ok())
    else {
        eprintln!("{SCRIPT_ARG} is run by openconnect for Archway, not by hand");
        return 1;
    };
    if fd != REPORT_FD {
        return 1;
    }
    let vars: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| KEYS.contains(&k.as_str()) || is_split_key(k))
        .collect();
    let line = serde_json::to_string(&vars).expect("strings serialize") + "\n";
    // SAFETY: the backend put the pipe on REPORT_FD for us; we own it from here and it's closed when `f` drops
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let _ = f.write_all(line.as_bytes());
    0
}

fn is_split_key(k: &str) -> bool {
    k.strip_prefix("CISCO_SPLIT_INC_")
        .is_some_and(|r| r.ends_with("_ADDR") || r.ends_with("_MASK"))
}

/// A report line: why the script ran, and for connect and reconnect what the FortiGate assigned. Bad split networks
/// are skipped and logged; a bad address or gateway is an error.
pub fn parse(line: &str, log: &dyn Fn(String)) -> Result<(Reason, Option<Pushed>), String> {
    let vars: BTreeMap<String, String> = serde_json::from_str(line)
        .map_err(|e| format!("unreadable report from the openconnect script: {e}"))?;
    let get = |k: &str| vars.get(k).map(|v| v.trim()).filter(|v| !v.is_empty());
    let reason = match get("reason") {
        Some("pre-init") => Reason::PreInit,
        Some("connect") => Reason::Connect,
        Some("disconnect") => Reason::Disconnect,
        Some("attempt-reconnect") => Reason::AttemptReconnect,
        Some("reconnect") => Reason::Reconnect,
        r => {
            return Err(format!(
                "the openconnect script ran for an unknown reason {r:?}"
            ));
        }
    };
    if !matches!(reason, Reason::Connect | Reason::Reconnect) {
        return Ok((reason, None));
    }
    let addr = |k: &str, what: &str| {
        get(k)
            .ok_or_else(|| format!("openconnect reported no {what}"))?
            .parse::<Ipv4Addr>()
            .map_err(|_| format!("openconnect reported a {what} that isn't an IPv4 address"))
    };
    let pushed = Pushed {
        gateway: addr("VPNGATEWAY", "gateway address")?,
        vip: addr("INTERNAL_IP4_ADDRESS", "VPN address")?,
        dns: get("INTERNAL_IP4_DNS")
            .unwrap_or("")
            .split_whitespace()
            .filter_map(|a| a.parse().ok())
            .take(3)
            .collect(),
        search: get("CISCO_DEF_DOMAIN")
            .unwrap_or("")
            .split([' ', ','])
            .filter_map(|d| d.parse().ok())
            .take(6)
            .collect(),
        split: split_networks(&get, log),
        mtu: get("INTERNAL_IP4_MTU").and_then(|m| m.parse().ok()),
        excludes: get("CISCO_SPLIT_EXC").is_some_and(|n| n != "0"),
    };
    Ok((reason, Some(pushed)))
}

/// `CISCO_SPLIT_INC_<n>_ADDR` / `_MASK` for n below `CISCO_SPLIT_INC`, without duplicates.
fn split_networks<'a>(get: &dyn Fn(&str) -> Option<&'a str>, log: &dyn Fn(String)) -> Vec<Ipv4Net> {
    let count: usize = get("CISCO_SPLIT_INC")
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    if count > MAX_SPLIT {
        log(format!(
            "openconnect reported {count} split networks; using the first {MAX_SPLIT}"
        ));
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for i in 0..count.min(MAX_SPLIT) {
        let net = |part: &str| {
            get(&format!("CISCO_SPLIT_INC_{i}_{part}"))?
                .parse::<Ipv4Addr>()
                .ok()
        };
        match (net("ADDR"), net("MASK")) {
            (Some(a), Some(m)) => match Ipv4Net::from_netmask(a, m) {
                Ok(n) if seen.insert(n) => out.push(n),
                Ok(_) => {}
                Err(e) => log(format!("ignoring split network {a} {m}: {e}")),
            },
            _ => log(format!("ignoring split network {i}: no address or mask")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn line(v: serde_json::Value) -> String {
        v.to_string()
    }

    #[test]
    fn a_connect_report_gives_address_dns_and_split_networks() {
        let l = line(json!({
            "reason": "connect",
            "VPNGATEWAY": "198.51.100.7",
            "INTERNAL_IP4_ADDRESS": "10.212.134.200",
            "INTERNAL_IP4_DNS": "10.0.0.53 10.0.0.54 bogus",
            "INTERNAL_IP4_MTU": "1354",
            "CISCO_DEF_DOMAIN": "corp.example lab.example",
            "CISCO_SPLIT_INC": "3",
            "CISCO_SPLIT_INC_0_ADDR": "10.0.0.0", "CISCO_SPLIT_INC_0_MASK": "255.255.255.0",
            "CISCO_SPLIT_INC_1_ADDR": "10.0.0.0", "CISCO_SPLIT_INC_1_MASK": "255.255.255.0",
            "CISCO_SPLIT_INC_2_ADDR": "192.168.5.0", "CISCO_SPLIT_INC_2_MASK": "255.0.255.0",
        }));
        let logged = std::cell::RefCell::new(vec![]);
        let (reason, p) = parse(&l, &|m| logged.borrow_mut().push(m)).unwrap();
        let p = p.unwrap();
        assert_eq!(reason, Reason::Connect);
        assert_eq!(
            (p.gateway, p.vip),
            (
                "198.51.100.7".parse().unwrap(),
                "10.212.134.200".parse().unwrap()
            )
        );
        assert_eq!(
            p.dns,
            [
                "10.0.0.53".parse::<Ipv4Addr>().unwrap(),
                "10.0.0.54".parse().unwrap()
            ]
        );
        assert_eq!(p.search.len(), 2);
        assert_eq!(
            p.split,
            ["10.0.0.0/24".parse::<Ipv4Net>().unwrap()],
            "duplicate dropped, bad mask skipped"
        );
        assert_eq!(p.mtu, Some(1354));
        assert!(!p.excludes);
        assert!(
            logged.borrow().iter().any(|m| m.contains("192.168.5.0")),
            "{:?}",
            logged.borrow()
        );
    }

    #[test]
    fn other_reasons_carry_nothing_and_bad_reports_are_errors() {
        let quiet = |_| {};
        assert_eq!(
            parse(&line(json!({"reason": "disconnect"})), &quiet),
            Ok((Reason::Disconnect, None))
        );
        assert!(parse(&line(json!({"reason": "rm -rf"})), &quiet).is_err());
        assert!(parse("not json", &quiet).is_err());
        let no_vip = line(json!({"reason": "connect", "VPNGATEWAY": "198.51.100.7"}));
        assert!(parse(&no_vip, &quiet).unwrap_err().contains("VPN address"));
        let v6 = line(
            json!({"reason": "connect", "VPNGATEWAY": "2001:db8::1", "INTERNAL_IP4_ADDRESS": "10.0.0.2"}),
        );
        assert!(parse(&v6, &quiet).unwrap_err().contains("gateway address"));
    }

    #[test]
    fn huge_split_counts_are_capped() {
        let l = line(json!({
            "reason": "connect", "VPNGATEWAY": "198.51.100.7", "INTERNAL_IP4_ADDRESS": "10.0.0.2",
            "CISCO_SPLIT_INC": "4000000000",
        }));
        assert!(parse(&l, &|_| {}).unwrap().1.unwrap().split.is_empty());
    }

    /// A FortiGate with one address object per host pushes hundreds of networks: all are kept, and a full report
    /// fits in one line.
    fn report_with(n: usize) -> String {
        let mut m = serde_json::Map::new();
        for (k, v) in [
            ("reason", "connect"),
            ("VPNGATEWAY", "198.51.100.7"),
            ("INTERNAL_IP4_ADDRESS", "10.0.0.2"),
        ] {
            m.insert(k.into(), v.into());
        }
        m.insert("CISCO_SPLIT_INC".into(), n.to_string().into());
        for i in 0..n {
            let addr = format!("10.{}.{}.{}", i / 65536, (i / 256) % 256, i % 256);
            m.insert(format!("CISCO_SPLIT_INC_{i}_ADDR"), addr.into());
            m.insert(
                format!("CISCO_SPLIT_INC_{i}_MASK"),
                "255.255.255.255".into(),
            );
        }
        serde_json::Value::Object(m).to_string()
    }

    #[test]
    fn hundreds_of_split_networks_are_all_kept() {
        let split = parse(&report_with(404), &|_| {}).unwrap().1.unwrap().split;
        assert_eq!(split.len(), 404);
        assert!(report_with(MAX_SPLIT).len() < MAX_LINE);
    }

    #[test]
    fn only_the_split_variables_are_reported() {
        assert!(is_split_key("CISCO_SPLIT_INC_12_ADDR") && is_split_key("CISCO_SPLIT_INC_0_MASK"));
        assert!(
            !is_split_key("CISCO_SPLIT_INC_0_PROTOCOL") && !is_split_key("CISCO_SPLIT_EXC_0_ADDR")
        );
    }
}
