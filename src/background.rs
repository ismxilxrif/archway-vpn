//! The app without a window. Closing the window while a connection is up or on its way leaves the app running in the
//! tray (tray.rs): Wayland can't hide a window, so the window really closes, and `run` opens a new one when the tray
//! asks. The connection, log and settings live in `App`, which outlives every window.

use crate::tray::{self, Command, Status};
use crate::{App, State};
use eframe::egui;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

/// How often the windowless loop reads backend events and tray commands.
const TICK: Duration = Duration::from_millis(250);

/// Seconds `Session::shutdown` waits for a clean disconnect before it closes the backend's stdin.
const SHUTDOWN: Duration = Duration::from_secs(8);

/// Open windows until the user quits, then end the session.
pub fn run(mut app: App, ctx: egui::Context, commands: Receiver<Command>) -> eframe::Result<()> {
    let result = loop {
        app.to_tray = false;
        let shown = eframe::run_native_ext(
            "Archway",
            crate::native_options(),
            Some(ctx.clone()),
            Box::new(|cc| {
                crate::theme::install(&cc.egui_ctx);
                Ok(Box::new(Window {
                    app: &mut app,
                    commands: &commands,
                }))
            }),
        );
        if shown.is_err() || !app.to_tray || !app.wait_in_tray(&commands) {
            break shown;
        }
    };
    if let Some(s) = app.session.take() {
        s.shutdown(SHUTDOWN);
    }
    result
}

/// One open window over the long-lived `App`.
struct Window<'a> {
    app: &'a mut App,
    commands: &'a Receiver<Command>,
}

impl eframe::App for Window<'_> {
    fn ui(&mut self, root: &mut egui::Ui, frame: &mut eframe::Frame) {
        let ctx = root.ctx().clone();
        while let Ok(cmd) = self.commands.try_recv() {
            self.app.command_in_window(cmd, &ctx);
        }
        self.app.ui(root, frame);
        self.app.sync_tray();
    }

    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        self.app.raw_input_hook(ctx, raw_input);
    }
}

impl App {
    /// Start the tray; without a tray host the app works as before, closing the window ends the session.
    pub fn start_tray(&mut self, tx: std::sync::mpsc::Sender<Command>, ctx: egui::Context) {
        match tray::Tray::spawn(tx, ctx) {
            Ok(t) => self.tray = Some(t),
            Err(e) => self.push_log(format!(
                "no tray icon ({e}): closing the window ends the connection"
            )),
        }
    }

    /// Closing the window keeps the app in the tray: a connection is up or on its way, a tray host shows the icon,
    /// and the user didn't pick Quit.
    pub fn closes_to_tray(&self) -> bool {
        !self.quit_requested && self.busy() && self.tray.as_ref().is_some_and(|t| t.online())
    }

    /// Returns true when the tray asked for the window.
    fn wait_in_tray(&mut self, commands: &Receiver<Command>) -> bool {
        loop {
            self.handle_events();
            self.sync_tray();
            match commands.recv_timeout(TICK) {
                Ok(Command::Open) => return true,
                Ok(Command::Disconnect) => self.disconnect(),
                Ok(Command::Quit) if self.unsaved() => {
                    // the window asks Save or Discard before quitting
                    self.quit_requested = true;
                    self.confirm_close = true;
                    return true;
                }
                Ok(Command::Quit) => return false,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return false,
            }
        }
    }

    fn command_in_window(&mut self, cmd: Command, ctx: &egui::Context) {
        match cmd {
            // Wayland ignores Focus from an app; then the taskbar entry flashes
            Command::Open => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                self.want_attention = true;
            }
            Command::Disconnect => self.disconnect(),
            Command::Quit => {
                self.quit_requested = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
    }

    pub fn sync_tray(&mut self) {
        let status = self.tray_status();
        if let Some(t) = &mut self.tray {
            t.set(status);
        }
    }

    pub fn tray_status(&self) -> Status {
        let Some(p) = self.cfg.profiles.get(self.profile_connected) else {
            return Status {
                active: false,
                text: State::Idle.label(crate::Kind::FortiGateIkev2).into(),
            };
        };
        let text = match (self.state, self.info.ip) {
            (State::Idle, _) => State::Idle.label(p.vpn.kind()).to_string(),
            (State::Connected, Some(ip)) => format!("Connected to {} ({ip})", p.name),
            (State::Connected, None) => format!("Connected to {}", p.name),
            (s, _) => format!("{}: {}", p.name, s.label(p.vpn.kind())),
        };
        Status {
            active: self.busy(),
            text,
        }
    }
}
