use crate::wireguard::TunnelInfo;
use std::collections::HashMap;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

pub enum TrayAction {
    ToggleTunnel(String),
    ShowWindow,
    Quit,
}

pub struct TrayController {
    tray: TrayIcon,
    menu_ids: HashMap<MenuId, TrayActionKind>,
    last_signature: String,
}

enum TrayActionKind {
    ToggleTunnel(String),
    ShowWindow,
    Quit,
}

impl TrayController {
    pub fn new(tunnels: &[TunnelInfo]) -> Result<Self, String> {
        let any_active = tunnels.iter().any(|t| t.active);
        let (menu, menu_ids) = build_menu(tunnels);
        let icon = build_shield_icon(any_active)?;

        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(if any_active {
                "WireGuard — Connected"
            } else {
                "WireGuard — Disconnected"
            })
            .with_icon(icon)
            .with_title("WG")
            .with_icon_as_template(false)
            .build()
            .map_err(|e| format!("Failed to create tray icon: {e}"))?;

        Ok(Self {
            tray,
            menu_ids,
            last_signature: compute_signature(tunnels),
        })
    }

    pub fn sync_if_changed(&mut self, tunnels: &[TunnelInfo]) {
        let sig = compute_signature(tunnels);
        if sig == self.last_signature {
            return;
        }
        self.last_signature = sig;

        let any_active = tunnels.iter().any(|t| t.active);
        let (menu, menu_ids) = build_menu(tunnels);
        self.menu_ids = menu_ids;
        self.tray.set_menu(Some(Box::new(menu)));
        let _ = self.tray.set_tooltip(Some(if any_active {
            "WireGuard — Connected"
        } else {
            "WireGuard — Disconnected"
        }));
        if let Ok(icon) = build_shield_icon(any_active) {
            let _ = self.tray.set_icon_with_as_template(Some(icon), false);
        }
    }

    pub fn poll_actions(&self) -> Vec<TrayAction> {
        let mut actions = Vec::new();
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if let Some(kind) = self.menu_ids.get(&event.id) {
                match kind {
                    TrayActionKind::ToggleTunnel(name) => {
                        actions.push(TrayAction::ToggleTunnel(name.clone()));
                    }
                    TrayActionKind::ShowWindow => actions.push(TrayAction::ShowWindow),
                    TrayActionKind::Quit => actions.push(TrayAction::Quit),
                }
            }
        }
        actions
    }
}

fn compute_signature(tunnels: &[TunnelInfo]) -> String {
    tunnels
        .iter()
        .map(|t| format!("{}:{}", t.name, if t.active { '1' } else { '0' }))
        .collect::<Vec<_>>()
        .join("|")
}

fn build_menu(tunnels: &[TunnelInfo]) -> (Menu, HashMap<MenuId, TrayActionKind>) {
    let menu = Menu::new();
    let mut ids = HashMap::new();

    let active_name = tunnels.iter().find(|t| t.active).map(|t| t.name.as_str());
    let status_text = match active_name {
        Some(name) => format!("Status: Connected ({name})"),
        None => "Status: Disconnected".to_string(),
    };
    let status_item = MenuItem::new(status_text, false, None);
    let _ = menu.append(&status_item);
    let _ = menu.append(&PredefinedMenuItem::separator());

    if tunnels.is_empty() {
        let empty = MenuItem::new("No tunnels imported", false, None);
        let _ = menu.append(&empty);
    } else {
        for tunnel in tunnels {
            let item = CheckMenuItem::new(&tunnel.name, true, tunnel.active, None);
            ids.insert(
                item.id().clone(),
                TrayActionKind::ToggleTunnel(tunnel.name.clone()),
            );
            let _ = menu.append(&item);
        }
    }

    let _ = menu.append(&PredefinedMenuItem::separator());

    let show_item = MenuItem::new("Open WireGuard", true, None);
    ids.insert(show_item.id().clone(), TrayActionKind::ShowWindow);
    let _ = menu.append(&show_item);

    let quit_item = MenuItem::new("Quit", true, None);
    ids.insert(quit_item.id().clone(), TrayActionKind::Quit);
    let _ = menu.append(&quit_item);

    (menu, ids)
}

fn build_shield_icon(active: bool) -> Result<Icon, String> {
    let size = 32usize;
    let mut rgba = vec![0u8; size * size * 4];

    // Normalized shield polygon in [-1, 1] x [-1, 1]
    let poly: &[(f32, f32)] = &[
        (0.0, -0.82),
        (0.68, -0.50),
        (0.58, 0.22),
        (0.0, 0.84),
        (-0.58, 0.22),
        (-0.68, -0.50),
    ];

    for y in 0..size {
        for x in 0..size {
            let px = (x as f32 + 0.5) / size as f32 * 2.0 - 1.0;
            let py = (y as f32 + 0.5) / size as f32 * 2.0 - 1.0;

            let inside = point_in_poly(px, py, poly);
            let dist = dist_to_poly_edges(px, py, poly);

            let alpha = if active {
                if inside || dist < 0.06 {
                    // Cut out a crisp inner dot when active so the state reads instantly
                    let center_dist = (px * px + (py + 0.04) * (py + 0.04)).sqrt();
                    if center_dist < 0.20 {
                        0u8
                    } else if dist < 0.06 && !inside {
                        ((1.0 - dist / 0.06) * 255.0) as u8
                    } else {
                        255u8
                    }
                } else {
                    0u8
                }
            } else if dist < 0.12 {
                let aa = (1.0 - (dist / 0.12).powf(2.5)).clamp(0.0, 1.0);
                (aa * 255.0) as u8
            } else {
                0u8
            };

            if alpha > 0 {
                let idx = (y * size + x) * 4;
                if active {
                    // Vibrant emerald shield when connected
                    rgba[idx] = 34;
                    rgba[idx + 1] = 197;
                    rgba[idx + 2] = 94;
                } else {
                    // Crisp light gray/white shield when disconnected
                    rgba[idx] = 225;
                    rgba[idx + 1] = 230;
                    rgba[idx + 2] = 240;
                }
                rgba[idx + 3] = alpha;
            }
        }
    }

    Icon::from_rgba(rgba, size as u32, size as u32)
        .map_err(|e| format!("Failed to build icon: {e}"))
}

fn point_in_poly(x: f32, y: f32, poly: &[(f32, f32)]) -> bool {
    let mut inside = false;
    let mut j = poly.len() - 1;
    for i in 0..poly.len() {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        let intersects = ((yi > y) != (yj > y))
            && (x < (xj - xi) * (y - yi) / (yj - yi + f32::EPSILON) + xi);
        if intersects {
            inside = !inside;
        }
        j = i;
    }
    inside
}

fn dist_to_poly_edges(x: f32, y: f32, poly: &[(f32, f32)]) -> f32 {
    let mut best = f32::MAX;
    for i in 0..poly.len() {
        let a = poly[i];
        let b = poly[(i + 1) % poly.len()];
        best = best.min(dist_to_segment(x, y, a.0, a.1, b.0, b.1));
    }
    best
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let c1 = vx * wx + vy * wy;
    if c1 <= 0.0 {
        return ((px - ax).powi(2) + (py - ay).powi(2)).sqrt();
    }
    let c2 = vx * vx + vy * vy;
    if c2 <= c1 {
        return ((px - bx).powi(2) + (py - by).powi(2)).sqrt();
    }
    let t = c1 / c2;
    let proj_x = ax + t * vx;
    let proj_y = ay + t * vy;
    ((px - proj_x).powi(2) + (py - proj_y).powi(2)).sqrt()
}
