use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MAX_CONFIG_BYTES: u64 = 64 * 1024;
#[cfg(target_os = "macos")]
const SUDOERS_FILE: &str = "/etc/sudoers.d/wg-client";

pub fn is_passwordless_configured() -> bool {
    #[cfg(target_os = "macos")]
    {
        Path::new(SUDOERS_FILE).exists()
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

#[cfg(target_os = "macos")]
pub fn install_passwordless_rule() -> Result<(), String> {
    let user = std::env::var("USER").map_err(|_| "Could not determine current user")?;
    if user.is_empty()
        || !user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err("Current username contains unsupported characters".to_string());
    }

    let wg_quick = find_wg_quick();
    let dir = tunnels_dir()?;
    let dir_str = dir.to_str().ok_or("Tunnels directory is not valid UTF-8")?;
    // Escape spaces for sudoers syntax.
    let sudoers_dir = dir_str.replace(' ', "\\ ");
    let rule = format!(
        "{user} ALL=(root) NOPASSWD: {wg_quick} up {sudoers_dir}/*.conf, {wg_quick} down {sudoers_dir}/*.conf"
    );

    let shell_cmd = format!(
        "TMP=$(mktemp /tmp/wg-client-sudoers.XXXXXX) && \
         printf '%s\\n' {} > \"$TMP\" && \
         chmod 440 \"$TMP\" && \
         /usr/sbin/visudo -cf \"$TMP\" >/dev/null && \
         mv \"$TMP\" {SUDOERS_FILE} || (rm -f \"$TMP\"; exit 1)",
        sh_quote(&rule)
    );
    let applescript = format!(
        "do shell script {} with administrator privileges",
        applescript_quote(&shell_cmd)
    );

    let output = Command::new("osascript")
        .arg("-e")
        .arg(&applescript)
        .output()
        .map_err(|e| format!("Failed to launch osascript: {e}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("User canceled") || stderr.contains("(-128)") {
            Err("Canceled by user".to_string())
        } else {
            Err(if stderr.is_empty() {
                "Failed to configure passwordless toggle".to_string()
            } else {
                stderr
            })
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TunnelInfo {
    pub name: String,
    pub path: PathBuf,
    pub public_key: Option<String>,
    pub address: Option<String>,
    pub dns: Option<String>,
    pub mtu: Option<String>,
    pub peer_public_key: Option<String>,
    pub endpoint: Option<String>,
    pub allowed_ips: Option<String>,
    pub persistent_keepalive: Option<String>,
    pub has_preshared_key: bool,
    pub active: bool,
}

#[cfg(not(target_os = "macos"))]
pub fn install_passwordless_rule() -> Result<(), String> {
    Err("One-click passwordless setup is only supported on macOS".to_string())
}

pub fn tunnels_dir() -> Result<PathBuf, String> {
    let base = dirs::data_dir().ok_or("Could not locate application data directory")?;
    let dir = base.join("wg-client").join("tunnels");
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create tunnels dir: {e}"))?;
    #[cfg(unix)]
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

pub fn list_active_tunnel_names() -> HashSet<String> {
    let mut active = HashSet::new();
    #[cfg(target_os = "macos")]
    {
        let dir = Path::new("/var/run/wireguard");
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("name")
                    && let Some(stem) = path.file_stem().and_then(|s| s.to_str())
                {
                    active.insert(stem.to_string());
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                let uevent_path = entry.path().join("uevent");
                if let Ok(uevent) = fs::read_to_string(uevent_path)
                    && uevent.contains("DEVTYPE=wireguard")
                {
                    active.insert(name);
                }
            }
        }
    }
    active
}

pub fn load_tunnels() -> Result<Vec<TunnelInfo>, String> {
    let dir = tunnels_dir()?;
    let active_names = list_active_tunnel_names();
    let mut tunnels = Vec::new();

    let entries = fs::read_dir(&dir).map_err(|e| format!("Failed to read tunnels dir: {e}"))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("conf") {
            continue;
        }
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let name = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("tunnel")
            .to_string();
        let mut info = parse_config(&name, &path, &content);
        info.active = active_names.contains(&info.name);
        tunnels.push(info);
    }

    tunnels.sort_by_key(|a| a.name.to_lowercase());
    Ok(tunnels)
}

pub fn import_tunnel(source: &Path) -> Result<String, String> {
    let raw_name = source
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or("Invalid filename")?;
    let name = sanitize_tunnel_name(raw_name);
    if name.is_empty() {
        return Err("Tunnel name cannot be empty".to_string());
    }

    let meta = fs::metadata(source).map_err(|e| format!("Failed to inspect file: {e}"))?;
    if !meta.is_file() {
        return Err("Selected path is not a regular file".to_string());
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err("Config file is too large (max 64 KiB)".to_string());
    }

    let content = fs::read_to_string(source).map_err(|e| format!("Failed to read file: {e}"))?;
    validate_config_safety(&content)?;

    let dir = tunnels_dir()?;
    let dest = dir.join(format!("{name}.conf"));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut file = opts
        .open(&dest)
        .map_err(|e| format!("Failed to create config file: {e}"))?;
    file.write_all(content.as_bytes())
        .map_err(|e| format!("Failed to save config: {e}"))?;
    Ok(name)
}

pub fn remove_tunnel(tunnel: &TunnelInfo) -> Result<(), String> {
    if tunnel.active {
        return Err("Deactivate the tunnel before removing it".to_string());
    }
    let safe_path = verify_managed_config_path(&tunnel.path)?;
    fs::remove_file(&safe_path).map_err(|e| format!("Failed to remove config: {e}"))
}

pub fn find_wg_quick() -> String {
    for candidate in ["/usr/local/bin/wg-quick", "/opt/homebrew/bin/wg-quick"] {
        if Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    "wg-quick".to_string()
}

pub fn find_wg() -> String {
    for candidate in ["/usr/local/bin/wg", "/opt/homebrew/bin/wg"] {
        if Path::new(candidate).exists() {
            return candidate.to_string();
        }
    }
    "wg".to_string()
}

pub fn run_wg_quick(action: &str, config_path: &Path) -> Result<String, String> {
    if action != "up" && action != "down" {
        return Err(format!("Unsupported action: {action}"));
    }

    let safe_path = verify_managed_config_path(config_path)?;
    let content =
        fs::read_to_string(&safe_path).map_err(|e| format!("Failed to read config: {e}"))?;
    validate_config_safety(&content)?;

    let path_str = safe_path.to_str().ok_or("Config path is not valid UTF-8")?;
    if path_str.chars().any(|c| c.is_control()) {
        return Err("Config path contains invalid control characters".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let wg_quick = find_wg_quick();
        // Fast path: if a scoped NOPASSWD sudoers rule is configured for wg-quick, toggle instantly.
        let sudo_attempt = Command::new("sudo")
            .env(
                "PATH",
                "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
            )
            .args(["-n", &wg_quick, action, path_str])
            .output();
        if let Ok(out) = sudo_attempt {
            if out.status.success() {
                return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
            }
            let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
            if !stderr.contains("password is required") && !stderr.contains("a password is required")
            {
                let raw = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(if raw.is_empty() {
                    format!("wg-quick {action} failed")
                } else {
                    raw
                });
            }
        }

        let shell_cmd = format!(
            "export PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin; {} {} {}",
            sh_quote(&wg_quick),
            action,
            sh_quote(path_str)
        );
        let applescript = format!(
            "do shell script {} with administrator privileges",
            applescript_quote(&shell_cmd)
        );

        let output = Command::new("osascript")
            .arg("-e")
            .arg(&applescript)
            .output()
            .map_err(|e| format!("Failed to launch osascript: {e}"))?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            if stderr.contains("User canceled") || stderr.contains("(-128)") {
                Err("Canceled by user".to_string())
            } else if stderr.is_empty() {
                Err(format!("wg-quick {action} failed"))
            } else {
                Err(stderr)
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let wg_quick = find_wg_quick();
        let output = Command::new("pkexec")
            .args([&wg_quick, action, path_str])
            .output()
            .map_err(|e| format!("Failed to launch pkexec: {e}"))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                format!("wg-quick {action} failed")
            } else {
                stderr
            })
        }
    }

    #[cfg(target_os = "windows")]
    {
        let tunnel_name = safe_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("Invalid tunnel name")?;
        let args = if action == "up" {
            vec!["/installtunnelservice", path_str]
        } else {
            vec!["/uninstalltunnelservice", tunnel_name]
        };
        let output = Command::new("wireguard.exe")
            .args(&args)
            .output()
            .map_err(|e| format!("Failed to launch wireguard.exe: {e}"))?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                format!("wireguard.exe {action} failed (run as Administrator)")
            } else {
                stderr
            })
        }
    }
}

pub fn fetch_public_ip() -> String {
    let output = Command::new("curl")
        .args([
            "-4",
            "-s",
            "-m",
            "5",
            "--max-filesize",
            "64",
            "https://ifconfig.me",
        ])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let ip = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if ip.parse::<Ipv4Addr>().is_ok() {
                ip
            } else {
                "Unavailable".to_string()
            }
        }
        _ => "Unavailable".to_string(),
    }
}

fn validate_config_safety(content: &str) -> Result<(), String> {
    if !content.contains("[Interface]") || !content.contains("[Peer]") {
        return Err("Invalid WireGuard config: missing [Interface] or [Peer] section".to_string());
    }
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            let k = key.trim().to_ascii_lowercase();
            let v = val.trim();
            if matches!(k.as_str(), "preup" | "postup" | "predown" | "postdown") && !v.is_empty() {
                return Err(format!(
                    "Refusing config with shell hook \"{}\" for security reasons",
                    key.trim()
                ));
            }
        }
    }
    Ok(())
}

fn verify_managed_config_path(path: &Path) -> Result<PathBuf, String> {
    let dir = tunnels_dir()?.canonicalize().map_err(|e| e.to_string())?;
    let symlink_meta =
        fs::symlink_metadata(path).map_err(|e| format!("Failed to inspect config: {e}"))?;
    if symlink_meta.file_type().is_symlink() || !symlink_meta.is_file() {
        return Err("Refusing non-regular or symlinked config file".to_string());
    }
    let canonical = path.canonicalize().map_err(|e| format!("Invalid config path: {e}"))?;
    if canonical.parent() != Some(dir.as_path())
        || canonical.extension().and_then(|s| s.to_str()) != Some("conf")
    {
        return Err("Config path is outside managed tunnels directory".to_string());
    }
    Ok(canonical)
}

fn parse_config(name: &str, path: &Path, content: &str) -> TunnelInfo {
    let mut info = TunnelInfo {
        name: name.to_string(),
        path: path.to_path_buf(),
        ..Default::default()
    };

    let mut section = "";
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.eq_ignore_ascii_case("[Interface]") {
            section = "interface";
            continue;
        }
        if line.eq_ignore_ascii_case("[Peer]") {
            section = "peer";
            continue;
        }

        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();

        match (section, key.as_str()) {
            ("interface", "privatekey") => {
                info.public_key = derive_public_key(&val);
            }
            ("interface", "address") => info.address = Some(val),
            ("interface", "dns") => info.dns = Some(val),
            ("interface", "mtu") => info.mtu = Some(val),
            ("peer", "publickey") => info.peer_public_key = Some(val),
            ("peer", "presharedkey") => info.has_preshared_key = !val.is_empty(),
            ("peer", "endpoint") => info.endpoint = Some(val),
            ("peer", "allowedips") => info.allowed_ips = Some(val),
            ("peer", "persistentkeepalive") => info.persistent_keepalive = Some(val),
            _ => {}
        }
    }

    info
}

fn derive_public_key(private_key: &str) -> Option<String> {
    let mut child = Command::new(find_wg())
        .arg("pubkey")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = writeln!(stdin, "{private_key}");
    }
    let output = child.wait_with_output().ok()?;
    if output.status.success() {
        let key = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if !key.is_empty() {
            return Some(key);
        }
    }
    None
}

fn sanitize_tunnel_name(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(32)
        .collect()
}

#[cfg(target_os = "macos")]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "macos")]
fn applescript_quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}
