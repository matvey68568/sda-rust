//! Trade confirmation windows: the per-account list (`ConfirmationFormWeb`)
//! and the periodic-check popup (`TradePopupForm`).

use crate::SdaApp;
use eframe::egui;
use steam_auth::Confirmation;

fn confirmation_card(
    ui: &mut egui::Ui,
    conf: &Confirmation,
    busy: bool,
    action: &mut Option<(Confirmation, bool)>,
) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(egui::RichText::new(&conf.headline).strong());
                ui.label(format!("Creator: {}", conf.creator_id));
                if !conf.summary.is_empty() {
                    ui.label(conf.summary.join("\n"));
                }
                ui.label(
                    egui::RichText::new(format!("{}  •  id {}", conf.conf_type.as_str(), conf.id))
                        .weak()
                        .small(),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::TOP), |ui| {
                let cancel_label = if conf.cancel.is_empty() {
                    "Cancel"
                } else {
                    conf.cancel.as_str()
                };
                if ui
                    .add_enabled(!busy, egui::Button::new(cancel_label))
                    .clicked()
                {
                    *action = Some((conf.clone(), false));
                }
                let accept_label = if conf.accept.is_empty() {
                    "Accept"
                } else {
                    conf.accept.as_str()
                };
                if ui
                    .add_enabled(!busy, egui::Button::new(accept_label))
                    .clicked()
                {
                    *action = Some((conf.clone(), true));
                }
            });
        });
    });
}

pub fn show_confirmations_window(app: &mut SdaApp, ctx: &egui::Context) {
    if !app.confirmations.open {
        return;
    }
    let mut open = app.confirmations.open;
    let title = format!("Trade Confirmations - {}", app.confirmations.account_name);
    let mut action: Option<(Confirmation, bool)> = None;
    let mut refresh_clicked = false;

    egui::Window::new(title)
        .open(&mut open)
        .default_size([620.0, 440.0])
        .show(ctx, |ui| {
            ui.horizontal(|ui| {
                let refresh_label = if app.confirmations.loading {
                    "Refreshing..."
                } else {
                    "Refresh"
                };
                if ui
                    .add_enabled(!app.confirmations.loading, egui::Button::new(refresh_label))
                    .clicked()
                {
                    refresh_clicked = true;
                }
                ui.label(
                    egui::RichText::new("Confirmations are also checked periodically when enabled in Settings.")
                        .weak()
                        .small(),
                );
            });
            ui.separator();

            if app.confirmations.loading && app.confirmations.items.is_empty() {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Loading confirmations...");
                });
            } else if let Some(err) = app.confirmations.error.clone() {
                ui.colored_label(egui::Color32::from_rgb(230, 90, 90), format!("Something went wrong:\n{err}"));
            } else if app.confirmations.items.is_empty() {
                ui.add_space(8.0);
                ui.label("Nothing to confirm/cancel");
            } else {
                let busy = app.confirmations.loading;
                let items = app.confirmations.items.clone();
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for conf in &items {
                            confirmation_card(ui, conf, busy, &mut action);
                            ui.add_space(4.0);
                        }
                    });
            }
        });

    app.confirmations.open = open;
    if refresh_clicked {
        app.refresh_confirmations_window();
    }
    if let Some((conf, accept)) = action {
        let name = app.confirmations.account_name.clone();
        app.confirmation_action(&name, &conf, accept);
    }
}

pub fn show_popup_window(app: &mut SdaApp, ctx: &egui::Context) {
    if !app.popup.open {
        return;
    }
    let mut open = app.popup.open;
    let mut action: Option<(String, Confirmation, bool)> = None;
    let busy = app.popup.pending.is_some();

    egui::Window::new("Trade Confirmations")
        .open(&mut open)
        .anchor(egui::Align2::RIGHT_BOTTOM, [-16.0, -16.0])
        .default_width(400.0)
        .show(ctx, |ui| {
            if !app.popup.status.is_empty() {
                ui.label(&app.popup.status);
                ui.add_space(4.0);
            }
            if app.popup.items.is_empty() {
                ui.label("Nothing to confirm/cancel");
                return;
            }
            let items = app.popup.items.clone();
            egui::ScrollArea::vertical()
                .max_height(380.0)
                .show(ui, |ui| {
                    for (account_name, conf) in &items {
                        egui::Frame::group(ui.style()).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                egui::RichText::new(format!(
                                    "{account_name}: {}",
                                    conf.headline
                                ))
                                .strong(),
                            );
                            if !conf.summary.is_empty() {
                                ui.label(conf.summary.join("\n"));
                            }
                            ui.label(
                                egui::RichText::new(conf.conf_type.as_str()).weak().small(),
                            );
                            ui.horizontal(|ui| {
                                let accept_label = if conf.accept.is_empty() {
                                    "Accept"
                                } else {
                                    conf.accept.as_str()
                                };
                                if ui
                                    .add_enabled(!busy, egui::Button::new(accept_label))
                                    .clicked()
                                {
                                    action = Some((account_name.clone(), conf.clone(), true));
                                }
                                let cancel_label = if conf.cancel.is_empty() {
                                    "Deny"
                                } else {
                                    conf.cancel.as_str()
                                };
                                if ui
                                    .add_enabled(!busy, egui::Button::new(cancel_label))
                                    .clicked()
                                {
                                    action = Some((account_name.clone(), conf.clone(), false));
                                }
                            });
                        });
                        ui.add_space(4.0);
                    }
                });
        });

    app.popup.open = open;
    if let Some((account_name, conf, accept)) = action {
        app.popup.pending = Some((account_name.clone(), conf.id, accept));
        app.popup.status = if accept {
            "Accepting...".into()
        } else {
            "Denying...".into()
        };
        app.confirmation_action(&account_name, &conf, accept);
    }
}
