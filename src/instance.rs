//! One GUI per session. The first instance owns a well-known name on the session D-Bus; a second launch (e.g. from
//! the app menu while the first runs in the tray) asks it to show its window and exits. Without this, a second
//! instance could start a second backend next to the first one's tunnel.

use crate::tray::Command;
use eframe::egui;
use std::sync::mpsc::Sender;
use zbus::blocking::Connection;
use zbus::fdo::{RequestNameFlags, RequestNameReply};

const NAME: &str = "io.github.teadrinkingprogrammer.archwayvpn";
const PATH: &str = "/io/github/teadrinkingprogrammer/archwayvpn";

pub enum Instance {
    /// this process is the one; keep the connection, it serves `Show`
    First(
        #[expect(
            dead_code,
            reason = "held: the name and the Show object live as long as the connection"
        )]
        Connection,
    ),
    /// another process runs and was asked to show its window
    Other,
    /// no session bus (or it refused); run without the check
    Unknown(String),
}

/// Claim the name, or hand over to the instance that has it.
pub fn claim(tx: Sender<Command>, ctx: egui::Context) -> Instance {
    match try_claim(tx, ctx) {
        Ok(i) => i,
        Err(e) => Instance::Unknown(e.to_string()),
    }
}

fn try_claim(tx: Sender<Command>, ctx: egui::Context) -> zbus::Result<Instance> {
    let conn = Connection::session()?;
    conn.object_server().at(PATH, Window { tx, ctx })?;
    match conn.request_name_with_flags(NAME, RequestNameFlags::DoNotQueue.into())? {
        RequestNameReply::PrimaryOwner | RequestNameReply::AlreadyOwner => {
            Ok(Instance::First(conn))
        }
        RequestNameReply::Exists | RequestNameReply::InQueue => {
            conn.call_method(Some(NAME), PATH, Some(NAME), "Show", &())?;
            Ok(Instance::Other)
        }
    }
}

/// The object a second launch calls.
struct Window {
    tx: Sender<Command>,
    ctx: egui::Context,
}

#[zbus::interface(name = "io.github.teadrinkingprogrammer.archwayvpn")]
impl Window {
    fn show(&self) {
        let _ = self.tx.send(Command::Open);
        self.ctx.request_repaint();
    }
}
