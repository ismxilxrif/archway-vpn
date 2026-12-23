//! The FortiGate SSL VPN type in the window: its New Connection form and its editor cards. The Network card is the
//! IKEv2 one.

use super::{
    FIELD_GAP, FIX_FIRST, Footer, fix_column, half, line_edit, missing_note, network_card, secret,
    secret_id,
};
use crate::config::{Auth, Kind};
use crate::diag::Fix;
use crate::form::{self, DraftOwner, Drafts, Field, Look, WIDE};
use crate::fortissl::FortiSsl;
use crate::theme;
use eframe::egui::{RichText, Ui};

const INTRO: &str = "SSL VPN tunnel mode to a FortiGate. You sign in with your username and password, then approve the MFA request if the FortiGate sends one. FortiOS 7.6.3 and newer don't have SSL VPN tunnel mode: use the IPsec FortiGate type there.";

/// New Connection, FortiGate SSL VPN: name and gateway; the rest is set in the editor.
pub fn new_form(ui: &mut Ui, nc: &mut crate::NewConnection) -> Footer {
    let t = theme::tokens(ui);
    ui.add(eframe::egui::Label::new(RichText::new(INTRO).color(t.secondary)).wrap());
    let missing = nc.missing(Kind::FortiGateSsl).map(str::to_owned);
    missing_note(ui, missing.as_deref());
    let name_error = nc.name.parse::<crate::net::ProfileName>().err();
    form::column(ui, WIDE, Field::Name.label(), |ui| {
        (
            line_edit(ui, &mut nc.name, "", Field::Name.label()),
            name_error.clone(),
        )
    });
    let gateway_error = match nc.gateway.trim() {
        "" => None,
        g => g.parse::<crate::net::Host>().err(),
    };
    form::column_help(
        ui,
        WIDE,
        Field::Gateway.label(),
        "The FortiGate's address. You enter the port, username and password next.",
        |ui| {
            (
                line_edit(
                    ui,
                    &mut nc.gateway,
                    "vpn.example.com",
                    Field::Gateway.label(),
                ),
                gateway_error.clone(),
            )
        },
    );
    let blocked = nc
        .blocked(Kind::FortiGateSsl)
        .or_else(|| (name_error.is_some() || gateway_error.is_some()).then(|| FIX_FIRST.into()));
    Footer {
        label: "Add Connection",
        blocked,
        profile: nc.forti_ssl().ok(),
    }
}

/// The editor: connection, sign-in, then security and network folded.
pub fn editor(
    ui: &mut Ui,
    drafts: &mut Drafts,
    owner: &DraftOwner,
    f: &mut FortiSsl,
    keyring_warning: Option<&str>,
    fix: Option<Fix>,
    scroll: bool,
) {
    connection_card(ui, drafts, owner, f, fix, scroll);
    sign_in_card(ui, drafts, owner, &mut f.auth, keyring_warning, fix, scroll);
    ui.horizontal(|ui| {
        ui.add_space(2.0);
        theme::eyebrow(ui, "Advanced");
    });
    security_card(ui, f);
    network_card(ui, drafts, owner, &mut f.network);
}

/// Gateway, port and realm.
fn connection_card(
    ui: &mut Ui,
    drafts: &mut Drafts,
    owner: &DraftOwner,
    f: &mut FortiSsl,
    fix: Option<Fix>,
    scroll: bool,
) {
    let key = |field: Field| (owner.clone(), field);
    theme::card(ui, |ui| {
        theme::card_title(ui, "Connection", Some("The FortiGate's SSL VPN address"));
        let w = half(ui);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = FIELD_GAP;
            fix_column(
                ui,
                w,
                Field::Gateway.label(),
                "",
                fix == Some(Fix::Gateway) && f.gateway.is_none(),
                scroll,
                |ui| {
                    let r = form::parsed_opt(
                        ui,
                        drafts,
                        key(Field::Gateway),
                        &mut f.gateway,
                        Look {
                            width: Some(w),
                            ..Look::hint("vpn.example.com")
                        },
                    );
                    (r, drafts.error(&key(Field::Gateway)).map(str::to_owned))
                },
            );
            form::parsed_field(
                ui,
                120.0,
                drafts,
                key(Field::SslPort),
                &mut f.port,
                Look {
                    help: "The FortiGate's SSL VPN port (config vpn ssl settings → port).",
                    ..Look::PORT
                },
            );
        });
        form::column_help(
            ui,
            w,
            Field::Realm.label(),
            "Only if your FortiGate's SSL VPN uses realms: the part after the address in the portal link (https://vpn.example.com/<realm>).",
            |ui| {
                let r = form::parsed_opt(
                    ui,
                    drafts,
                    key(Field::Realm),
                    &mut f.realm,
                    Look {
                        width: Some(w),
                        ..Look::hint("none")
                    },
                );
                (r, drafts.error(&key(Field::Realm)).map(str::to_owned))
            },
        );
    });
}

/// Username and password; MFA follows from the FortiGate.
#[allow(clippy::too_many_arguments)]
fn sign_in_card(
    ui: &mut Ui,
    drafts: &mut Drafts,
    owner: &DraftOwner,
    a: &mut Auth,
    keyring_warning: Option<&str>,
    fix: Option<Fix>,
    scroll: bool,
) {
    let key = (owner.clone(), Field::Username);
    theme::card(ui, |ui| {
        theme::card_title(
            ui,
            "Sign-in",
            Some(
                "Checked by the FortiGate (RADIUS, LDAP or local), with MFA by push or code if it's set up",
            ),
        );
        let w = half(ui);
        let credentials = fix == Some(Fix::Credentials);
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = FIELD_GAP;
            fix_column(
                ui,
                w,
                Field::Username.label(),
                "",
                credentials && a.username.is_none(),
                scroll,
                |ui| {
                    let r = form::parsed_opt(
                        ui,
                        drafts,
                        key.clone(),
                        &mut a.username,
                        Look {
                            width: Some(w),
                            ..Look::default()
                        },
                    );
                    (r, drafts.error(&key).map(str::to_owned))
                },
            );
            let pointed = credentials && a.username.is_some() && a.password.is_empty();
            fix_column(ui, w, "Password", "", pointed, scroll, |ui| {
                (
                    secret(
                        ui,
                        secret_id(owner, "password"),
                        &mut a.password,
                        "Password",
                        w,
                    ),
                    None,
                )
            });
        });
        ui.checkbox(&mut a.save_password, "Save password")
            .on_hover_text(
                "Unchecked: the password is only kept in memory until the app is closed",
            );
        if let Some(w) = keyring_warning {
            ui.label(
                RichText::new(w)
                    .monospace()
                    .color(theme::tokens(ui).warning),
            );
        }
    });
}

/// Certificate check and DTLS.
fn security_card(ui: &mut Ui, f: &mut FortiSsl) {
    let summary = format!(
        "{} · {}",
        if f.verify_cert {
            "certificate verified"
        } else {
            "certificate not verified"
        },
        if f.dtls { "DTLS" } else { "TCP only" }
    );
    theme::fold_card(ui, "Security and Transport", &summary, false, |ui| {
        ui.checkbox(&mut f.verify_cert, "Verify the FortiGate's certificate")
            .on_hover_text("Against your system's certificate authorities. The tunnel then accepts only the key the sign-in saw.");
        if !f.verify_cert {
            let warning = "Without verification, anyone between you and the FortiGate can pose as it and receive your password. Only turn this off if the FortiGate's certificate can't be verified.";
            ui.add(
                eframe::egui::Label::new(RichText::new(warning).color(theme::tokens(ui).warning))
                    .wrap(),
            );
        }
        ui.checkbox(&mut f.dtls, "Use DTLS (UDP) when the FortiGate offers it")
            .on_hover_text(
                "Faster than TCP. Turn it off if the tunnel stalls on networks that block UDP.",
            );
    });
}
