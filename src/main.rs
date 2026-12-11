mod tray;
mod wireguard;

use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Margin, Pos2, Rect, RichText, Sense, Shape, Stroke,
    Vec2,
};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};
use tray::{TrayAction, TrayController};
use wireguard::TunnelInfo;

// Midnight / Linear-inspired palette
const BG_CANVAS: Color32 = Color32::from_rgb(13, 16, 23);
const BG_SIDEBAR: Color32 = Color32::from_rgb(18, 22, 31);
const BG_CARD: Color32 = Color32::from_rgb(24, 29, 41);
const BG_CARD_ALT: Color32 = Color32::from_rgb(30, 36, 51);
const BG_ROW_SELECTED: Color32 = Color32::from_rgb(33, 44, 68);
const BG_ROW_HOVER: Color32 = Color32::from_rgb(26, 32, 46);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(38, 45, 62);
const BORDER_STRONG: Color32 = Color32::from_rgb(56, 68, 94);

const TEXT_PRIMARY: Color32 = Color32::from_rgb(240, 243, 248);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(154, 164, 184);
const TEXT_DIM: Color32 = Color32::from_rgb(106, 117, 138);

const EMERALD: Color32 = Color32::from_rgb(34, 197, 94);
const EMERALD_DARK: Color32 = Color32::from_rgb(20, 62, 38);
const EMERALD_SOFT: Color32 = Color32::from_rgba_premultiplied(34, 197, 94, 34);
const EMERALD_GLOW: Color32 = Color32::from_rgba_premultiplied(34, 197, 94, 58);

const BLUE: Color32 = Color32::from_rgb(59, 130, 246);
const BLUE_SOFT: Color32 = Color32::from_rgba_premultiplied(59, 130, 246, 38);

const CORAL: Color32 = Color32::from_rgb(239, 68, 68);
const CORAL_HOVER: Color32 = Color32::from_rgb(220, 52, 52);

const AMBER: Color32 = Color32::from_rgb(245, 158, 11);

enum BgMessage {
    ToggleFinished {
        tunnel_name: String,
        action: String,
        result: Result<String, String>,
    },
    PasswordlessFinished(Result<(), String>),
    IpFetched(String),
}

struct WgClientApp {
    tunnels: Vec<TunnelInfo>,
    selected: Option<String>,
    busy: bool,
    status_message: String,
    status_is_error: bool,
    public_ip: String,
    ip_loading: bool,
    passwordless_enabled: bool,
    allow_quit: bool,
    last_refresh: Instant,
    copied_label: Option<(String, Instant)>,
    tray: Option<TrayController>,
    rx: Receiver<BgMessage>,
    tx: mpsc::Sender<BgMessage>,
}

impl WgClientApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_theme(&cc.egui_ctx);
        let (tx, rx) = mpsc::channel();
        let mut app = Self {
            tunnels: Vec::new(),
            selected: None,
            busy: false,
            status_message: "Ready".to_string(),
            status_is_error: false,
            public_ip: "—".to_string(),
            ip_loading: false,
            passwordless_enabled: wireguard::is_passwordless_configured(),
            allow_quit: false,
            last_refresh: Instant::now() - Duration::from_secs(10),
            copied_label: None,
            tray: None,
            rx,
            tx,
        };
        app.reload_tunnels();
        match TrayController::new(&app.tunnels) {
            Ok(tray) => app.tray = Some(tray),
            Err(e) => {
                eprintln!("Tray init error: {e}");
                app.status_message = e;
                app.status_is_error = true;
            }
        }
        app.trigger_ip_refresh();
        app
    }

    fn reload_tunnels(&mut self) {
        match wireguard::load_tunnels() {
            Ok(list) => {
                self.tunnels = list;
                if let Some(sel) = &self.selected {
                    if !self.tunnels.iter().any(|t| &t.name == sel) {
                        self.selected = self.tunnels.first().map(|t| t.name.clone());
                    }
                } else {
                    self.selected = self.tunnels.first().map(|t| t.name.clone());
                }
            }
            Err(e) => {
                self.status_message = e;
                self.status_is_error = true;
            }
        }
        self.last_refresh = Instant::now();
    }

    fn refresh_active_flags(&mut self) {
        let active = wireguard::list_active_tunnel_names();
        for t in &mut self.tunnels {
            t.active = active.contains(&t.name);
        }
        self.last_refresh = Instant::now();
    }

    fn selected_tunnel(&self) -> Option<&TunnelInfo> {
        let name = self.selected.as_ref()?;
        self.tunnels.iter().find(|t| &t.name == name)
    }

    fn trigger_import(&mut self) {
        let picked = rfd::FileDialog::new()
            .set_title("Import WireGuard Tunnel")
            .add_filter("WireGuard Config", &["conf"])
            .pick_file();

        let Some(path) = picked else {
            return;
        };

        match wireguard::import_tunnel(&path) {
            Ok(name) => {
                self.selected = Some(name.clone());
                self.reload_tunnels();
                self.status_message = format!("Imported tunnel \"{name}\"");
                self.status_is_error = false;
            }
            Err(e) => {
                self.status_message = e;
                self.status_is_error = true;
            }
        }
    }

    fn trigger_remove(&mut self) {
        let Some(tunnel) = self.selected_tunnel().cloned() else {
            return;
        };
        match wireguard::remove_tunnel(&tunnel) {
            Ok(()) => {
                self.status_message = format!("Removed tunnel \"{}\"", tunnel.name);
                self.status_is_error = false;
                self.selected = None;
                self.reload_tunnels();
            }
            Err(e) => {
                self.status_message = e;
                self.status_is_error = true;
            }
        }
    }

    fn trigger_toggle(&mut self, tunnel: TunnelInfo) {
        if self.busy {
            return;
        }
        let action = if tunnel.active { "down" } else { "up" }.to_string();
        let verb = if action == "up" {
            "Activating"
        } else {
            "Deactivating"
        };
        self.busy = true;
        self.status_message = format!("{verb} \"{}\"...", tunnel.name);
        self.status_is_error = false;

        let tx = self.tx.clone();
        let name = tunnel.name.clone();
        let path = tunnel.path.clone();
        thread::spawn(move || {
            let result = wireguard::run_wg_quick(&action, &path);
            let _ = tx.send(BgMessage::ToggleFinished {
                tunnel_name: name,
                action,
                result,
            });
        });
    }

    fn trigger_passwordless_setup(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.status_message = "Requesting one-time permission...".to_string();
        self.status_is_error = false;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = wireguard::install_passwordless_rule();
            let _ = tx.send(BgMessage::PasswordlessFinished(res));
        });
    }

    fn trigger_ip_refresh(&mut self) {
        if self.ip_loading {
            return;
        }
        self.ip_loading = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let ip = wireguard::fetch_public_ip();
            let _ = tx.send(BgMessage::IpFetched(ip));
        });
    }

    fn poll_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BgMessage::ToggleFinished {
                    tunnel_name,
                    action,
                    result,
                } => {
                    self.busy = false;
                    self.refresh_active_flags();
                    match result {
                        Ok(_) => {
                            let state = if action == "up" {
                                "connected"
                            } else {
                                "disconnected"
                            };
                            self.status_message = format!("Tunnel \"{tunnel_name}\" {state}");
                            self.status_is_error = false;
                            self.trigger_ip_refresh();
                        }
                        Err(e) => {
                            self.status_message = e;
                            self.status_is_error = true;
                        }
                    }
                }
                BgMessage::PasswordlessFinished(res) => {
                    self.busy = false;
                    self.passwordless_enabled = wireguard::is_passwordless_configured();
                    match res {
                        Ok(()) => {
                            self.status_message =
                                "Passwordless toggle enabled (no more prompts)".to_string();
                            self.status_is_error = false;
                        }
                        Err(e) => {
                            self.status_message = e;
                            self.status_is_error = true;
                        }
                    }
                }
                BgMessage::IpFetched(ip) => {
                    self.ip_loading = false;
                    self.public_ip = ip;
                }
            }
        }

        if let Some((_, ts)) = &self.copied_label
            && ts.elapsed() > Duration::from_secs(2)
        {
            self.copied_label = None;
        }
    }

    fn copy_text(&mut self, ctx: &egui::Context, id: &str, value: &str) {
        ctx.copy_text(value.to_string());
        self.copied_label = Some((id.to_string(), Instant::now()));
        self.status_message = format!("Copied {id} to clipboard");
        self.status_is_error = false;
    }

    fn is_copied(&self, id: &str) -> bool {
        self.copied_label
            .as_ref()
            .map(|(k, _)| k == id)
            .unwrap_or(false)
    }
}

impl eframe::App for WgClientApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_messages();
        if let Some(tray) = &self.tray {
            let actions = tray.poll_actions();
            for action in actions {
                match action {
                    TrayAction::ToggleTunnel(name) => {
                        if let Some(t) = self.tunnels.iter().find(|t| t.name == name).cloned() {
                            self.selected = Some(name);
                            self.trigger_toggle(t);
                        }
                    }
                    TrayAction::ShowWindow => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    TrayAction::Quit => {
                        self.allow_quit = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
        }
        // Keep running in the menu bar when clicking the red close button.
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        if self.last_refresh.elapsed() >= Duration::from_secs(2) {
            self.refresh_active_flags();
        }
        if let Some(tray) = &mut self.tray {
            tray.sync_if_changed(&self.tunnels);
        }
        ctx.request_repaint_after(Duration::from_millis(200));

        let pulse = (ctx.input(|i| i.time) * 2.8).sin() as f32 * 0.5 + 0.5;

        // ── Left Sidebar ───────────────────────────────────────────
        egui::SidePanel::left("tunnels_sidebar")
            .resizable(false)
            .exact_width(256.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(14, 16)),
            )
            .show(ctx, |ui| {
                // Brand header with custom painted shield logo
                ui.horizontal(|ui| {
                    let (logo_rect, _) = ui.allocate_exact_size(Vec2::splat(36.0), Sense::hover());
                    draw_logo_mark(ui.painter(), logo_rect, true);
                    ui.add_space(6.0);
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("WireGuard")
                                .size(17.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            RichText::new("RUST DESKTOP")
                                .size(9.5)
                                .strong()
                                .color(TEXT_DIM),
                        );
                    });
                });

                ui.add_space(18.0);

                ui.horizontal(|ui| {
                    ui.label(RichText::new("TUNNELS").size(10.5).strong().color(TEXT_DIM));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let count = self.tunnels.len().to_string();
                        pill_badge(ui, &count, TEXT_SECONDARY, BG_CARD_ALT, BORDER_SUBTLE);
                    });
                });
                ui.add_space(8.0);

                // Reserve bottom space for Import / Remove buttons, keep tunnel list at TOP
                let list_height = (ui.available_height() - 56.0).max(80.0);
                egui::ScrollArea::vertical()
                    .id_salt("tunnel_list_scroll")
                    .max_height(list_height)
                    .show(ui, |ui| {
                        ui.set_min_height(list_height);
                        if self.tunnels.is_empty() {
                            ui.add_space(16.0);
                            ui.vertical_centered(|ui| {
                                ui.label(
                                    RichText::new("No tunnels yet")
                                        .size(13.0)
                                        .color(TEXT_SECONDARY),
                                );
                                ui.add_space(4.0);
                                ui.label(
                                    RichText::new("Click Import to add a .conf file")
                                        .size(11.0)
                                        .color(TEXT_DIM),
                                );
                            });
                        } else {
                            let items: Vec<(String, Option<String>, bool)> = self
                                .tunnels
                                .iter()
                                .map(|t| (t.name.clone(), t.endpoint.clone(), t.active))
                                .collect();

                            for (name, endpoint, active) in items {
                                let is_selected = self.selected.as_deref() == Some(name.as_str());
                                let resp_id = ui.make_persistent_id(("tunnel_row", &name));
                                let hovered = ui
                                    .ctx()
                                    .read_response(resp_id)
                                    .map(|r| r.hovered())
                                    .unwrap_or(false);

                                let bg = if is_selected {
                                    BG_ROW_SELECTED
                                } else if hovered {
                                    BG_ROW_HOVER
                                } else {
                                    Color32::TRANSPARENT
                                };
                                let border = if is_selected {
                                    Stroke::new(1.0_f32, BLUE.linear_multiply(0.55))
                                } else {
                                    Stroke::NONE
                                };

                                let row_frame = egui::Frame::new()
                                    .fill(bg)
                                    .stroke(border)
                                    .corner_radius(CornerRadius::same(9))
                                    .inner_margin(Margin::symmetric(12, 10))
                                    .show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.horizontal(|ui| {
                                            let (dot_rect, _) = ui.allocate_exact_size(
                                                Vec2::splat(16.0),
                                                Sense::hover(),
                                            );
                                            if active {
                                                let halo_r = 6.0 + pulse * 2.2;
                                                ui.painter().circle_filled(
                                                    dot_rect.center(),
                                                    halo_r,
                                                    EMERALD_GLOW,
                                                );
                                                ui.painter().circle_filled(
                                                    dot_rect.center(),
                                                    4.5,
                                                    EMERALD,
                                                );
                                            } else {
                                                ui.painter().circle_filled(
                                                    dot_rect.center(),
                                                    4.2,
                                                    TEXT_DIM,
                                                );
                                            }

                                            ui.add_space(4.0);
                                            ui.vertical(|ui| {
                                                ui.horizontal(|ui| {
                                                    ui.label(
                                                        RichText::new(&name)
                                                            .size(13.5)
                                                            .strong()
                                                            .color(TEXT_PRIMARY),
                                                    );
                                                    if active {
                                                        ui.with_layout(
                                                            Layout::right_to_left(Align::Center),
                                                            |ui| {
                                                                pill_badge(
                                                                    ui,
                                                                    "ON",
                                                                    EMERALD,
                                                                    EMERALD_SOFT,
                                                                    EMERALD.linear_multiply(0.45),
                                                                );
                                                            },
                                                        );
                                                    }
                                                });
                                                if let Some(ep) = endpoint {
                                                    ui.label(
                                                        RichText::new(ep)
                                                            .size(11.0)
                                                            .monospace()
                                                            .color(TEXT_DIM),
                                                    );
                                                }
                                            });
                                        });
                                    });

                                let interact =
                                    ui.interact(row_frame.response.rect, resp_id, Sense::click());
                                if is_selected {
                                    let bar = Rect::from_min_max(
                                        Pos2::new(
                                            row_frame.response.rect.left() + 2.0,
                                            row_frame.response.rect.top() + 10.0,
                                        ),
                                        Pos2::new(
                                            row_frame.response.rect.left() + 5.0,
                                            row_frame.response.rect.bottom() - 10.0,
                                        ),
                                    );
                                    ui.painter().rect_filled(bar, 2.0, BLUE);
                                }
                                if interact.clicked() {
                                    self.selected = Some(name);
                                }
                                ui.add_space(6.0);
                            }
                        }
                    });

                ui.add_space(8.0);
                divider_line(ui);
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    let import_btn = egui::Button::new(
                        RichText::new("+  Import Tunnel")
                            .size(12.5)
                            .color(Color32::WHITE)
                            .strong(),
                    )
                    .fill(BLUE)
                    .min_size(Vec2::new(178.0, 34.0))
                    .corner_radius(CornerRadius::same(8));

                    if ui.add_enabled(!self.busy, import_btn).clicked() {
                        self.trigger_import();
                    }

                    let can_remove = !self.busy
                        && self
                            .selected_tunnel()
                            .map(|t| !t.active)
                            .unwrap_or(false);
                    let remove_btn = egui::Button::new(
                        RichText::new("−").size(16.0).strong().color(if can_remove {
                            TEXT_SECONDARY
                        } else {
                            TEXT_DIM
                        }),
                    )
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .min_size(Vec2::new(40.0, 34.0))
                    .corner_radius(CornerRadius::same(8));
                    if ui
                        .add_enabled(can_remove, remove_btn)
                        .on_hover_text("Remove selected inactive tunnel")
                        .clicked()
                    {
                        self.trigger_remove();
                    }
                });
            });

        // ── Bottom Status Bar ──────────────────────────────────────
        egui::TopBottomPanel::bottom("status_bar")
            .frame(
                egui::Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(18, 9)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (dot_color, msg_color) = if self.status_is_error {
                        (CORAL, CORAL)
                    } else if self.busy {
                        (AMBER, TEXT_PRIMARY)
                    } else {
                        (EMERALD, TEXT_SECONDARY)
                    };
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 3.2, dot_color);
                    ui.add_space(2.0);
                    ui.label(RichText::new(&self.status_message).size(12.0).color(msg_color));

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let refresh_label = if self.ip_loading { "..." } else { "↻" };
                        let rbtn = egui::Button::new(
                            RichText::new(refresh_label).size(12.5).color(TEXT_PRIMARY),
                        )
                        .fill(BG_CARD)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .min_size(Vec2::new(26.0, 22.0))
                        .corner_radius(CornerRadius::same(6));
                        if ui
                            .add_enabled(!self.ip_loading, rbtn)
                            .on_hover_text("Refresh public IP")
                            .clicked()
                        {
                            self.trigger_ip_refresh();
                        }

                        ui.add_space(4.0);
                        egui::Frame::new()
                            .fill(BG_CARD)
                            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                            .corner_radius(CornerRadius::same(6))
                            .inner_margin(Margin::symmetric(9, 3))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new(format!("IP  {}", self.public_ip))
                                        .size(11.5)
                                        .monospace()
                                        .color(TEXT_PRIMARY),
                                );
                            });

                        if !self.passwordless_enabled {
                            ui.add_space(8.0);
                            let perm_btn = egui::Button::new(
                                RichText::new("Enable 1-Click Toggle")
                                    .size(11.0)
                                    .color(BLUE)
                                    .strong(),
                            )
                            .fill(BLUE_SOFT)
                            .stroke(Stroke::new(1.0_f32, BLUE.linear_multiply(0.5)))
                            .corner_radius(CornerRadius::same(6))
                            .min_size(Vec2::new(138.0, 22.0));
                            if ui
                                .add_enabled(!self.busy, perm_btn)
                                .on_hover_text(
                                    "Grant one-time permission so Activate/Deactivate never asks for a password",
                                )
                                .clicked()
                            {
                                self.trigger_passwordless_setup();
                            }
                        }
                    });
                });
            });

        // ── Main Content Area ──────────────────────────────────────
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(BG_CANVAS)
                    .inner_margin(Margin::same(24)),
            )
            .show(ctx, |ui| {
                let Some(tunnel) = self.selected_tunnel().cloned() else {
                    ui.vertical_centered(|ui| {
                        ui.add_space(130.0);
                        let (logo_rect, _) =
                            ui.allocate_exact_size(Vec2::splat(64.0), Sense::hover());
                        draw_logo_mark(ui.painter(), logo_rect, false);
                        ui.add_space(18.0);
                        ui.label(
                            RichText::new("No tunnel selected")
                                .size(20.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Import a WireGuard .conf file to get started.")
                                .size(13.5)
                                .color(TEXT_SECONDARY),
                        );
                        ui.add_space(22.0);
                        let btn = egui::Button::new(
                            RichText::new("+  Import Tunnel from File...")
                                .size(14.0)
                                .color(Color32::WHITE)
                                .strong(),
                        )
                        .fill(BLUE)
                        .min_size(Vec2::new(240.0, 42.0))
                        .corner_radius(CornerRadius::same(10));
                        if ui.add(btn).clicked() {
                            self.trigger_import();
                        }
                    });
                    return;
                };

                egui::ScrollArea::vertical().show(ui, |ui| {
                    // ── Hero Card ──────────────────────────────────
                    let hero_stroke = if tunnel.active {
                        Stroke::new(1.0_f32, EMERALD.linear_multiply(0.5))
                    } else {
                        Stroke::new(1.0_f32, BORDER_STRONG)
                    };
                    egui::Frame::new()
                        .fill(BG_CARD)
                        .stroke(hero_stroke)
                        .corner_radius(CornerRadius::same(14))
                        .inner_margin(Margin::same(22))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                // Status power circle
                                let (icon_rect, _) =
                                    ui.allocate_exact_size(Vec2::splat(54.0), Sense::hover());
                                if tunnel.active {
                                    ui.painter().circle_filled(
                                        icon_rect.center(),
                                        26.0 + pulse * 2.5,
                                        EMERALD_SOFT,
                                    );
                                    ui.painter().circle_filled(
                                        icon_rect.center(),
                                        23.0,
                                        EMERALD_DARK,
                                    );
                                    ui.painter().circle_stroke(
                                        icon_rect.center(),
                                        23.0,
                                        Stroke::new(1.5_f32, EMERALD),
                                    );
                                } else {
                                    ui.painter().circle_filled(
                                        icon_rect.center(),
                                        23.0,
                                        BG_CARD_ALT,
                                    );
                                    ui.painter().circle_stroke(
                                        icon_rect.center(),
                                        23.0,
                                        Stroke::new(1.5_f32, BORDER_STRONG),
                                    );
                                }
                                draw_power_glyph(
                                    ui.painter(),
                                    icon_rect.center(),
                                    if tunnel.active { EMERALD } else { TEXT_DIM },
                                );

                                ui.add_space(12.0);
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(&tunnel.name)
                                            .size(23.0)
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    ui.add_space(5.0);
                                    ui.horizontal(|ui| {
                                        if tunnel.active {
                                            pill_badge(
                                                ui,
                                                "●  CONNECTED",
                                                EMERALD,
                                                EMERALD_SOFT,
                                                EMERALD.linear_multiply(0.5),
                                            );
                                        } else {
                                            pill_badge(
                                                ui,
                                                "○  DISCONNECTED",
                                                TEXT_SECONDARY,
                                                BG_CARD_ALT,
                                                BORDER_STRONG,
                                            );
                                        }
                                        if tunnel.has_preshared_key {
                                            pill_badge(
                                                ui,
                                                "PSK PROTECTED",
                                                BLUE,
                                                BLUE_SOFT,
                                                BLUE.linear_multiply(0.45),
                                            );
                                        }
                                    });
                                });

                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    let (label, fill, hover_fill) = if self.busy {
                                        ("Working...", BG_CARD_ALT, BG_CARD_ALT)
                                    } else if tunnel.active {
                                        ("Deactivate", CORAL, CORAL_HOVER)
                                    } else {
                                        ("Activate", EMERALD, Color32::from_rgb(28, 175, 82))
                                    };
                                    let btn = egui::Button::new(
                                        RichText::new(label)
                                            .size(14.0)
                                            .color(Color32::WHITE)
                                            .strong(),
                                    )
                                    .fill(fill)
                                    .min_size(Vec2::new(142.0, 42.0))
                                    .corner_radius(CornerRadius::same(10));

                                    let resp = ui.add_enabled(!self.busy, btn);
                                    if resp.hovered() && !self.busy {
                                        ui.painter().rect_stroke(
                                            resp.rect,
                                            CornerRadius::same(10),
                                            Stroke::new(1.5_f32, hover_fill),
                                            egui::StrokeKind::Outside,
                                        );
                                    }
                                    if resp.clicked() {
                                        self.trigger_toggle(tunnel.clone());
                                    }
                                });
                            });

                            ui.add_space(18.0);
                            divider_line(ui);
                            ui.add_space(14.0);

                            // Mini stats row
                            let col_w = (ui.available_width() - 24.0) / 3.0;
                            ui.horizontal(|ui| {
                                stat_tile(
                                    ui,
                                    col_w,
                                    "PUBLIC IP",
                                    &self.public_ip,
                                    if tunnel.active { EMERALD } else { TEXT_PRIMARY },
                                );
                                ui.add_space(12.0);
                                stat_tile(
                                    ui,
                                    col_w,
                                    "TUNNEL ADDRESS",
                                    tunnel.address.as_deref().unwrap_or("—"),
                                    TEXT_PRIMARY,
                                );
                                ui.add_space(12.0);
                                stat_tile(
                                    ui,
                                    col_w,
                                    "MTU",
                                    tunnel.mtu.as_deref().unwrap_or("Auto"),
                                    TEXT_PRIMARY,
                                );
                            });
                        });

                    ui.add_space(16.0);

                    // ── Interface Card ─────────────────────────────
                    section_card(ui, "INTERFACE", |ui| {
                        let copied_pub = self.is_copied("public key");
                        if copyable_row(
                            ui,
                            "Public key",
                            tunnel.public_key.as_deref().unwrap_or("—"),
                            copied_pub,
                            tunnel.public_key.is_some(),
                        ) && let Some(v) = &tunnel.public_key
                        {
                            self.copy_text(ctx, "public key", v);
                        }
                        row_divider(ui);
                        info_row(ui, "Addresses", tunnel.address.as_deref().unwrap_or("—"));
                        row_divider(ui);
                        info_row(ui, "DNS servers", tunnel.dns.as_deref().unwrap_or("—"));
                        row_divider(ui);
                        info_row(ui, "MTU", tunnel.mtu.as_deref().unwrap_or("Automatic"));
                    });

                    ui.add_space(16.0);

                    // ── Peer Card ──────────────────────────────────
                    section_card(ui, "PEER", |ui| {
                        let copied_peer = self.is_copied("peer key");
                        if copyable_row(
                            ui,
                            "Public key",
                            tunnel.peer_public_key.as_deref().unwrap_or("—"),
                            copied_peer,
                            tunnel.peer_public_key.is_some(),
                        ) && let Some(v) = &tunnel.peer_public_key
                        {
                            self.copy_text(ctx, "peer key", v);
                        }
                        row_divider(ui);
                        let copied_ep = self.is_copied("endpoint");
                        if copyable_row(
                            ui,
                            "Endpoint",
                            tunnel.endpoint.as_deref().unwrap_or("—"),
                            copied_ep,
                            tunnel.endpoint.is_some(),
                        ) && let Some(v) = &tunnel.endpoint
                        {
                            self.copy_text(ctx, "endpoint", v);
                        }
                        row_divider(ui);
                        info_row(
                            ui,
                            "Allowed IPs",
                            tunnel.allowed_ips.as_deref().unwrap_or("—"),
                        );
                        row_divider(ui);
                        let ka = tunnel
                            .persistent_keepalive
                            .as_deref()
                            .map(|v| format!("{v} s"))
                            .unwrap_or_else(|| "Off".to_string());
                        info_row(ui, "Keepalive", &ka);
                        row_divider(ui);
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [140.0, 22.0],
                                egui::Label::new(
                                    RichText::new("Preshared key")
                                        .size(12.5)
                                        .color(TEXT_SECONDARY),
                                ),
                            );
                            if tunnel.has_preshared_key {
                                pill_badge(
                                    ui,
                                    "Enabled",
                                    EMERALD,
                                    EMERALD_SOFT,
                                    EMERALD.linear_multiply(0.45),
                                );
                            } else {
                                pill_badge(ui, "None", TEXT_DIM, BG_CARD_ALT, BORDER_SUBTLE);
                            }
                        });
                    });
                });
            });
    }
}

fn section_card(ui: &mut egui::Ui, title: &str, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(18))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).size(10.5).strong().color(BLUE));
            ui.add_space(10.0);
            add_contents(ui);
        });
}

fn stat_tile(ui: &mut egui::Ui, width: f32, label: &str, value: &str, value_color: Color32) {
    egui::Frame::new()
        .fill(BG_CARD_ALT)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_min_width(width - 24.0);
            ui.set_max_width(width - 24.0);
            ui.vertical(|ui| {
                ui.label(RichText::new(label).size(9.5).strong().color(TEXT_DIM));
                ui.add_space(3.0);
                ui.label(
                    RichText::new(value)
                        .size(13.5)
                        .monospace()
                        .strong()
                        .color(value_color),
                );
            });
        });
}

fn info_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.add_sized(
            [140.0, 22.0],
            egui::Label::new(RichText::new(label).size(12.5).color(TEXT_SECONDARY)),
        );
        ui.label(
            RichText::new(value)
                .size(12.5)
                .monospace()
                .color(TEXT_PRIMARY),
        );
    });
}

fn copyable_row(
    ui: &mut egui::Ui,
    label: &str,
    value: &str,
    copied: bool,
    can_copy: bool,
) -> bool {
    let mut clicked = false;
    ui.horizontal(|ui| {
        ui.add_sized(
            [140.0, 22.0],
            egui::Label::new(RichText::new(label).size(12.5).color(TEXT_SECONDARY)),
        );
        ui.label(
            RichText::new(value)
                .size(12.0)
                .monospace()
                .color(TEXT_PRIMARY),
        );
        if can_copy {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let text = if copied { "Copied" } else { "Copy" };
                let color = if copied { EMERALD } else { TEXT_SECONDARY };
                let btn = egui::Button::new(RichText::new(text).size(10.5).color(color))
                    .fill(if copied { EMERALD_SOFT } else { BG_CARD_ALT })
                    .stroke(Stroke::new(
                        1.0_f32,
                        if copied {
                            EMERALD.linear_multiply(0.5)
                        } else {
                            BORDER_SUBTLE
                        },
                    ))
                    .corner_radius(CornerRadius::same(5))
                    .min_size(Vec2::new(48.0, 20.0));
                if ui.add(btn).clicked() {
                    clicked = true;
                }
            });
        }
    });
    clicked
}

fn pill_badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    egui::Frame::new()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(CornerRadius::same(99))
        .inner_margin(Margin::symmetric(8, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(9.5).strong().color(fg));
        });
}

fn divider_line(ui: &mut egui::Ui) {
    let rect = ui
        .allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover())
        .0;
    ui.painter().line_segment(
        [rect.left_center(), rect.right_center()],
        Stroke::new(1.0_f32, BORDER_SUBTLE),
    );
}

fn row_divider(ui: &mut egui::Ui) {
    ui.add_space(6.0);
    divider_line(ui);
    ui.add_space(6.0);
}

fn draw_logo_mark(painter: &egui::Painter, rect: Rect, vibrant: bool) {
    let c = rect.center();
    let bg = if vibrant {
        Color32::from_rgb(24, 48, 86)
    } else {
        BG_CARD_ALT
    };
    let fg = if vibrant { BLUE } else { TEXT_DIM };
    let r = rect.width().min(rect.height()) * 0.48;
    painter.rect_filled(rect, CornerRadius::same((r * 0.55) as u8), bg);
    painter.rect_stroke(
        rect,
        CornerRadius::same((r * 0.55) as u8),
        Stroke::new(1.2_f32, fg.linear_multiply(0.75)),
        egui::StrokeKind::Inside,
    );

    // Minimalist geometric shield silhouette
    let s = rect.width() * 0.28;
    let pts = vec![
        Pos2::new(c.x, c.y - s * 1.15),
        Pos2::new(c.x + s * 0.95, c.y - s * 0.65),
        Pos2::new(c.x + s * 0.78, c.y + s * 0.42),
        Pos2::new(c.x, c.y + s * 1.12),
        Pos2::new(c.x - s * 0.78, c.y + s * 0.42),
        Pos2::new(c.x - s * 0.95, c.y - s * 0.65),
    ];
    painter.add(Shape::closed_line(pts, Stroke::new(2.0_f32, fg)));
    painter.circle_filled(c, s * 0.24, if vibrant { EMERALD } else { TEXT_DIM });
}

fn draw_power_glyph(painter: &egui::Painter, c: Pos2, color: Color32) {
    let r = 9.0_f32;
    let segments = 22;
    let start = -std::f32::consts::FRAC_PI_2 + 0.55;
    let end = start + std::f32::consts::TAU - 1.10;
    let pts: Vec<Pos2> = (0..=segments)
        .map(|i| {
            let t = i as f32 / segments as f32;
            let a = start + (end - start) * t;
            Pos2::new(c.x + a.cos() * r, c.y + a.sin() * r)
        })
        .collect();
    painter.add(Shape::line(pts, Stroke::new(2.4_f32, color)));
    painter.line_segment(
        [Pos2::new(c.x, c.y - r - 2.0), Pos2::new(c.x, c.y - 1.0)],
        Stroke::new(2.4_f32, color),
    );
}

fn configure_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_CARD;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = BLUE_SOFT;
    visuals.selection.stroke = Stroke::new(1.0_f32, BLUE);
    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.corner_radius = CornerRadius::same(7);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(7);
    visuals.widgets.active.corner_radius = CornerRadius::same(7);
    ctx.set_visuals(visuals);
}

fn load_app_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../assets/icon_512.png");
    let img = image::load_from_memory(bytes).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("WireGuard Rust Client")
        .with_inner_size([920.0, 590.0])
        .with_min_inner_size([740.0, 480.0]);
    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "WireGuard Rust Client",
        options,
        Box::new(|cc| Ok(Box::new(WgClientApp::new(cc)))),
    )
}
