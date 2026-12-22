//! FortiGate SSL VPN tunnels on openconnect, in the privileged backend. openconnect never runs as root: the backend
//! makes a tun device owned by the user, starts openconnect as the user on it with the session cookie on stdin and
//! the gateway's key pinned, and does the network setup itself from what openconnect's script reports (ocscript.rs).
//! After that the backend drops to the user plus CAP_NET_ADMIN, like the IKEv2 path, and waits for the session to end.

use crate::backend::{STOP, bdbg, blog, nets, status};
use crate::charon::Established;
use crate::net::{Ipv4Net, Mtu};
use crate::ocscript::{self, Pushed, Reason};
use crate::privdrop::NonRootUid;
use crate::protocol::{BackendEvent, SslRequest};
use crate::tunnel::{Tunnel, TunnelOpts};
use crate::{netlink, privdrop};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

const PATHS: [&str; 4] = [
    "/usr/sbin/openconnect",
    "/usr/bin/openconnect",
    "/sbin/openconnect",
    "/bin/openconnect",
];
/// How long openconnect may take from start to a tunnel.
const START_TIMEOUT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(200);

pub fn binary() -> Option<&'static Path> {
    PATHS.into_iter().map(Path::new).find(|p| p.is_file())
}

pub fn install_hint() -> String {
    crate::diag(
        "error",
        "openconnect isn't installed",
        "FortiGate SSL VPN connections run on it",
        "install the archway-vpn-openconnect package, or openconnect: sudo apt install openconnect (Debian, Ubuntu), \
         sudo dnf install openconnect (Fedora), sudo pacman -S openconnect (Arch)",
    )
}

/// The privileged side of an SSL VPN connection, from `archway-vpn --backend`.
pub fn run_privileged(r: &SslRequest) -> Result<(), String> {
    let bin = binary().ok_or_else(install_hint)?;
    let uid = privdrop::pkexec_uid()?;
    // the same lock as IKEv2: one VPN session at a time, whatever its type
    let _lock = crate::charon::lock()?;
    let n = netlink::purge()?;
    if n > 0 {
        blog(format!("purged {n} stale item(s) from a previous run"));
    }
    netlink::ensure_free(&r.ifname)?;
    crate::systemd::guard(&r.ifname)?;
    // DNS is set here, with the search domains: not by `Tunnel::configure`
    let opts = TunnelOpts {
        ifname: r.ifname.clone(),
        mtu: r.mtu,
        routes: r.routes.overrides(),
        block_ipv6: r.block_ipv6,
        set_dns: false,
    };
    status(BackendEvent::SslStart {
        gateway: r.gateway.clone(),
    });
    let mut tun = Tunnel::create_tun(&opts, uid.get(), &bdbg)?;
    let result = session(bin, r, uid, &mut tun, opts);
    tun.down(&bdbg);
    if result.is_ok() {
        blog("disconnected".into());
        status(BackendEvent::Disconnected);
    }
    result
}

/// Start openconnect, set up the tunnel once it's up, wait, stop openconnect. The caller removes the tun device.
fn session(
    bin: &Path,
    r: &SslRequest,
    uid: NonRootUid,
    tun: &mut Tunnel,
    opts: TunnelOpts,
) -> Result<(), String> {
    let (mut child, reports) = spawn(bin, r, uid)?;
    let result = (|| {
        let Some(pushed) = wait_connected(&mut child, &reports)? else {
            return Ok(());
        };
        configure(tun, &pushed, r, opts)?;
        privdrop::drop_to(uid)?;
        blog(
            "running as your user now, keeping only the network-admin and kill capabilities".into(),
        );
        status(BackendEvent::Connected);
        watch(&mut child, &reports, &pushed)
    })();
    stop(&mut child);
    result
}

/// openconnect's command line. The cookie goes on stdin, never here.
fn args(r: &SslRequest, script: &str) -> Vec<String> {
    let mut a: Vec<String> = [
        "--protocol=fortinet",
        "--non-inter",
        "--cookie-on-stdin",
        "--interface",
    ]
    .map(String::from)
    .into();
    a.push(r.ifname.to_string());
    a.extend(["--servercert".into(), r.pin.to_string()]);
    a.extend(["--script".into(), script.into()]);
    if !r.dtls {
        a.push("--no-dtls".into());
    }
    if r.verbose {
        a.push("--verbose".into());
    }
    a.push(format!("https://{}:{}/", r.gateway, r.port));
    a
}

/// `s` as one word for `sh -c` (openconnect runs its script through the shell).
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// openconnect as `uid`, with the report pipe on `REPORT_FD`; its output goes to the log.
fn spawn(bin: &Path, r: &SslRequest, uid: NonRootUid) -> Result<(Child, Receiver<String>), String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    let script = format!(
        "{} {}",
        sh_quote(&exe.to_string_lossy()),
        ocscript::SCRIPT_ARG
    );
    let (read, write) = pipe()?;
    let write_fd = std::os::fd::AsRawFd::as_raw_fd(&write);
    let mut cmd = Command::new(bin);
    cmd.args(args(r, &script))
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C")
        .env(ocscript::FD_VAR, ocscript::REPORT_FD.to_string())
        .uid(uid.get())
        .gid(privdrop::primary_gid(uid.get())?)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: only async-signal-safe calls (dup2, prctl) between fork and exec
    unsafe {
        cmd.pre_exec(move || {
            // dup2 clears close-on-exec: the pipe stays open through openconnect into its script
            if libc::dup2(write_fd, ocscript::REPORT_FD) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // openconnect must not outlive the backend
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    blog(format!("starting openconnect for {}:{}", r.gateway, r.port));
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("cannot start openconnect: {e}"))?;
    drop(write);
    let mut stdin = child.stdin.take().expect("piped stdin");
    let cookie = format!("SVPNCOOKIE={}\n", r.cookie.expose());
    let fed = stdin.write_all(cookie.as_bytes());
    drop(stdin);
    if let Err(e) = fed {
        stop(&mut child);
        return Err(format!("openconnect didn't take the session cookie: {e}"));
    }
    log_lines(child.stdout.take().expect("piped stdout"));
    log_lines(child.stderr.take().expect("piped stderr"));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(std::fs::File::from(read));
        loop {
            // a line over the cap arrives in pieces, which don't parse: the session then ends with an error
            let mut line = String::new();
            match (&mut reader)
                .take(ocscript::MAX_LINE as u64)
                .read_line(&mut line)
            {
                Ok(n) if n > 0 && tx.send(line).is_ok() => {}
                _ => break,
            }
        }
    });
    Ok((child, rx))
}

fn pipe() -> Result<(OwnedFd, OwnedFd), String> {
    let mut fds = [0; 2];
    // SAFETY: pipe2 fills `fds` with two new descriptors we then own
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: just created by pipe2, owned by nothing else
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn log_lines(r: impl Read + Send + 'static) {
    std::thread::spawn(move || {
        for l in BufReader::new(r).lines().map_while(Result::ok) {
            if !l.trim().is_empty() {
                blog(format!("openconnect: {l}"));
            }
        }
    });
}

/// Wait for the script's connect report; None when the user disconnected first.
fn wait_connected(child: &mut Child, reports: &Receiver<String>) -> Result<Option<Pushed>, String> {
    let t0 = Instant::now();
    loop {
        if STOP.load(Ordering::SeqCst) {
            return Ok(None);
        }
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(crate::diag(
                "error",
                "openconnect stopped before the tunnel was up",
                &format!("it exited with {st}"),
                "the log above has its reason; a rejected session means signing in again",
            ));
        }
        if t0.elapsed() > START_TIMEOUT {
            return Err(format!(
                "no tunnel {}s after starting openconnect",
                START_TIMEOUT.as_secs()
            ));
        }
        match reports.recv_timeout(POLL) {
            Ok(line) => match ocscript::parse(&line, &|m| blog(m))? {
                (Reason::Connect, Some(p)) => return Ok(Some(p)),
                (reason, _) => bdbg(format!("openconnect script: {reason:?}")),
            },
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                return Err("openconnect closed the report pipe without reporting a tunnel".into());
            }
        }
    }
}

/// Address, routes, the gateway route, IPv6 block and DNS for what the FortiGate assigned.
fn configure(
    tun: &mut Tunnel,
    p: &Pushed,
    r: &SslRequest,
    mut opts: TunnelOpts,
) -> Result<(), String> {
    blog(format!(
        "SSL VPN tunnel up: ip {} gateway {}",
        p.vip, p.gateway
    ));
    status(BackendEvent::Established { ip: p.vip });
    if !p.split.is_empty() {
        blog(format!(
            "split networks from the FortiGate: [{}]",
            nets(&p.split)
        ));
    }
    if p.excludes {
        blog("the FortiGate pushed split-exclude networks; Archway doesn't apply them".into());
    }
    // openconnect knows the tunnel's overhead: never go above its MTU
    if let Some(m) = p
        .mtu
        .filter(|m| *m < u16::from(opts.mtu))
        .and_then(|m| Mtu::try_from(m).ok())
    {
        opts.mtu = m;
    }
    // no traffic selectors here: the split networks, or else everything
    let est = Established {
        gateway: p.gateway,
        vip: p.vip,
        remote_ts: vec![Ipv4Net::ALL],
        split: p.split.clone(),
    };
    tun.configure(&est, &opts, &bdbg)?;
    if r.set_dns && !p.dns.is_empty() {
        // a DNS failure leaves a working tunnel: warn, don't fail
        match crate::resolved::set_link(tun.index.get(), &p.dns, &p.search, tun.full) {
            Ok(()) => bdbg(format!("DNS servers {:?} on {}", p.dns, r.ifname)),
            Err(e) => blog(format!("WARNING: the VPN's DNS servers weren't set: {e}")),
        }
    }
    status(BackendEvent::TunnelUp {
        ifname: r.ifname.clone(),
        ip: p.vip,
        routes: tun.routes.clone(),
        full_tunnel: tun.full,
    });
    blog(format!(
        "tunnel up: {} ip={} routes [{}]",
        r.ifname,
        p.vip,
        nets(&tun.routes)
    ));
    Ok(())
}

/// Wait until the user disconnects, openconnect stops, or a reconnect changes what was set up.
fn watch(child: &mut Child, reports: &Receiver<String>, first: &Pushed) -> Result<(), String> {
    let mut reason = "disconnect requested".to_string();
    while !STOP.load(Ordering::SeqCst) {
        if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
            reason = format!("openconnect stopped ({st}); the gateway may have ended the session");
            break;
        }
        match reports.recv_timeout(POLL) {
            Ok(line) => match ocscript::parse(&line, &|m| blog(m))? {
                (Reason::AttemptReconnect, _) => {
                    blog("connection lost; openconnect is reconnecting".into())
                }
                (Reason::Reconnect, Some(p)) if p == *first => blog("reconnected".into()),
                (Reason::Reconnect, Some(_)) => {
                    return Err(crate::diag(
                        "error",
                        "the FortiGate assigned other settings after reconnecting",
                        "the address, DNS or split networks changed",
                        "connect again",
                    ));
                }
                (Reason::Disconnect, _) => {
                    reason = "openconnect disconnected".into();
                    break;
                }
                (r, _) => bdbg(format!("openconnect script: {r:?}")),
            },
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {}
        }
    }
    blog(format!("disconnecting: {reason}"));
    status(BackendEvent::Disconnecting);
    Ok(())
}

/// SIGTERM, so openconnect logs out of the FortiGate; SIGKILL if it hasn't exited after 5 s.
fn stop(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    // SAFETY: kill(2) on our own child's pid, which can't be reused before we reap it
    unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(5) {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{Port, SessionCookie, SpkiPin};
    use crate::protocol::Routes;

    fn request() -> SslRequest {
        SslRequest {
            gateway: "vpn.example.com".parse().unwrap(),
            port: Port::new(10443).unwrap(),
            cookie: SessionCookie::try_from("cookie-secret".to_string()).unwrap(),
            pin: SpkiPin([0; 32]),
            dtls: false,
            ifname: "archway0".parse().unwrap(),
            mtu: Mtu::try_from(1400).unwrap(),
            routes: Routes::Gateway,
            block_ipv6: true,
            set_dns: true,
            verbose: true,
        }
    }

    #[test]
    fn the_command_line_pins_the_key_and_never_holds_the_cookie() {
        let a = args(&request(), "'/usr/bin/archway-vpn' --openconnect-script").join(" ");
        assert_eq!(
            a,
            "--protocol=fortinet --non-inter --cookie-on-stdin --interface archway0 \
             --servercert pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA= \
             --script '/usr/bin/archway-vpn' --openconnect-script --no-dtls --verbose https://vpn.example.com:10443/"
        );
        assert!(!a.contains("cookie-secret"));
    }

    #[test]
    fn the_script_path_is_one_shell_word() {
        assert_eq!(sh_quote("/opt/my app/it's"), r"'/opt/my app/it'\''s'");
    }
}
