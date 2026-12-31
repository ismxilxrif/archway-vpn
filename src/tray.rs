//! The tray icon: a StatusNotifierItem over the session D-Bus (ksni). GNOME shows it only with the AppIndicator
//! extension (on by default in Ubuntu); KDE and most other desktops show it as is. The item runs on ksni's own
//! thread and sends what the user picks to the GUI thread as a `Command`.

use eframe::egui;
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::StandardItem;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;

/// What the user picked in the tray menu, or asked for by launching the app again (instance.rs).
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Command {
    Open,
    Disconnect,
    Quit,
}

/// What the tray shows: `active` while a connection is up or on its way.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct Status {
    pub active: bool,
    pub text: String,
}

/// The running tray item.
pub struct Tray {
    handle: Handle<Item>,
    /// a tray host shows the item; false when the host went away (e.g. the GNOME extension was turned off)
    online: Arc<AtomicBool>,
    shown: Status,
}

impl Tray {
    /// Fails when no tray host runs (e.g. stock GNOME without the AppIndicator extension).
    pub fn spawn(tx: Sender<Command>, ctx: egui::Context) -> Result<Tray, ksni::Error> {
        let online = Arc::new(AtomicBool::new(true));
        let item = Item {
            status: Status {
                active: false,
                text: "Disconnected".into(),
            },
            tx,
            ctx,
            online: online.clone(),
            color: app_icon(false),
            gray: app_icon(true),
        };
        let shown = item.status.clone();
        let handle = item.spawn()?;
        Ok(Tray {
            handle,
            online,
            shown,
        })
    }

    /// Whether closing the window can leave the app in the tray: a host must show the item.
    pub fn online(&self) -> bool {
        self.online.load(Ordering::SeqCst) && !self.handle.is_closed()
    }

    pub fn set(&mut self, status: Status) {
        if status != self.shown {
            self.shown = status.clone();
            self.handle.update(|item| item.status = status);
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.handle.shutdown().wait();
    }
}

/// The ksni side, owned by ksni's thread.
struct Item {
    status: Status,
    tx: Sender<Command>,
    /// wakes the window, when one is open, so it handles the command on its next frame
    ctx: egui::Context,
    online: Arc<AtomicBool>,
    color: ksni::Icon,
    gray: ksni::Icon,
}

impl Item {
    fn send(&self, cmd: Command) {
        let _ = self.tx.send(cmd);
        self.ctx.request_repaint();
    }

    fn entry(label: &str, enabled: bool, cmd: Command) -> ksni::MenuItem<Self> {
        StandardItem {
            label: label.into(),
            enabled,
            activate: Box::new(move |item: &mut Self| item.send(cmd)),
            ..Default::default()
        }
        .into()
    }
}

impl ksni::Tray for Item {
    fn id(&self) -> String {
        "archway-vpn".into()
    }

    fn title(&self) -> String {
        format!("Archway: {}", self.status.text)
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::Communications
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let icon = if self.status.active {
            &self.color
        } else {
            &self.gray
        };
        vec![icon.clone()]
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "Archway".into(),
            description: self.status.text.clone(),
            ..Default::default()
        }
    }

    /// A left click opens the window.
    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(Command::Open);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        vec![
            StandardItem {
                label: self.status.text.clone(),
                enabled: false,
                ..Default::default()
            }
            .into(),
            ksni::MenuItem::Separator,
            Self::entry("Open Archway", true, Command::Open),
            Self::entry("Disconnect", self.status.active, Command::Disconnect),
            Self::entry("Quit", true, Command::Quit),
        ]
    }

    fn watcher_online(&self) {
        self.online.store(true, Ordering::SeqCst);
    }

    /// Keep the item: the host may come back (a GNOME Shell restart).
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.online.store(false, Ordering::SeqCst);
        true
    }
}

/// Tray icons are drawn at 16-48 px; 64 px is plenty and keeps each D-Bus reply small.
const ICON_SIZE: u32 = 64;

/// The app icon as a 64 px ARGB32 pixmap, gray for "not connected".
fn app_icon(gray: bool) -> ksni::Icon {
    let png = eframe::icon_data::from_png_bytes(include_bytes!("../assets/archway-vpn-256.png"))
        .expect("valid icon png");
    let mut rgba = shrink(&png.rgba, png.width, ICON_SIZE);
    if gray {
        rgba.chunks_exact_mut(4).for_each(grayscale);
    }
    ksni::Icon {
        width: ICON_SIZE as i32,
        height: ICON_SIZE as i32,
        data: to_argb(rgba),
    }
}

/// Box-filter a square RGBA image of side `from` down to side `to` (`from` a multiple of `to`).
fn shrink(rgba: &[u8], from: u32, to: u32) -> Vec<u8> {
    let f = (from / to) as usize;
    let (from, to) = (from as usize, to as usize);
    let mut out = Vec::with_capacity(to * to * 4);
    for y in 0..to {
        for x in 0..to {
            let mut sum = [0u32; 4];
            for dy in 0..f {
                for dx in 0..f {
                    let i = ((y * f + dy) * from + x * f + dx) * 4;
                    for (s, v) in sum.iter_mut().zip(&rgba[i..i + 4]) {
                        *s += u32::from(*v);
                    }
                }
            }
            out.extend(sum.map(|s| (s / (f * f) as u32) as u8));
        }
    }
    out
}

/// Luma (BT.601) in place of the color, alpha kept; a little lighter so it still reads on dark panels.
fn grayscale(px: &mut [u8]) {
    let [r, g, b] = [px[0], px[1], px[2]].map(u32::from);
    let l = ((299 * r + 587 * g + 114 * b) / 1000 + 40).min(255) as u8;
    px[..3].fill(l);
}

/// RGBA to ARGB, which StatusNotifierItem wants in network byte order.
fn to_argb(mut rgba: Vec<u8>) -> Vec<u8> {
    rgba.chunks_exact_mut(4).for_each(|px| px.rotate_right(1));
    rgba
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_is_64_px_argb() {
        for gray in [false, true] {
            let icon = app_icon(gray);
            assert_eq!((icon.width, icon.height), (64, 64));
            assert_eq!(icon.data.len(), 64 * 64 * 4);
        }
    }

    #[test]
    fn shrink_averages_each_block() {
        // 2x2 to 1x1: one opaque red, three transparent black
        let mut rgba = vec![0u8; 16];
        rgba[..4].copy_from_slice(&[200, 0, 0, 255]);
        assert_eq!(shrink(&rgba, 2, 1), [50, 0, 0, 63]);
    }

    #[test]
    fn gray_keeps_alpha_and_argb_moves_it_first() {
        let mut px = [255, 0, 0, 128];
        grayscale(&mut px);
        assert_eq!(px, [116, 116, 116, 128]);
        assert_eq!(to_argb(vec![1, 2, 3, 4]), [4, 1, 2, 3]);
    }
}
