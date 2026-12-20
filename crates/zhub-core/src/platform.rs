use crate::error::{ZhubError, ZhubResult};
use crate::types::{
    Capabilities, DiagnosticItem, DiagnosticReport, InstalledApp, NetworkReport, ZapretConfig,
    ZapretInstallStatus,
};
use rand::Rng;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
const REQUIRED_WINDOWS_FILES: &[&str] = &[
    "winws.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "cygwin1.dll",
];

#[cfg(windows)]
const REQUIRED_WINDOWS_V2_FILES: &[&str] = &[
    "winws2.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "cygwin1.dll",
];

const REQUIRED_LUA_FILES: &[&str] = &["zapret-lib.lua", "zapret-antidpi.lua", "blobs.lua"];

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub state_file: PathBuf,
    pub secrets_file: PathBuf,
    pub custom_strategies_dir: PathBuf,
    pub zapret_dir: PathBuf,
    pub zapret2_dir: PathBuf,
    pub lua_dir: PathBuf,
    pub lists_dir: PathBuf,
    pub fake_dir: PathBuf,
    pub backup_dir: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Self {
        let elevated = is_elevated();

        let env_path = |key: &str| -> Option<PathBuf> {
            if elevated {
                return None;
            }
            std::env::var_os(key).and_then(|v| {
                let s = v.to_string_lossy().trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(s))
                }
            })
        };

        #[cfg(windows)]
        let (base_cfg, base_data, zapret_dir) = {
            let cfg = env_path("ZHUB_CONFIG_DIR").unwrap_or_else(|| {
                std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .or_else(dirs::config_dir)
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("zhub")
            });
            let data = env_path("ZHUB_DATA_DIR").unwrap_or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .map(PathBuf::from)
                    .or_else(dirs::data_local_dir)
                    .unwrap_or_else(|| cfg.clone())
                    .join("zhub")
            });
            let zapret = env_path("ZHUB_ZAPRET_DIR").unwrap_or_else(|| data.join("zapret"));
            (cfg, data, zapret)
        };

        #[cfg(not(windows))]
        let (base_cfg, base_data, zapret_dir) = if elevated {
            // Root daemon must ignore all user/env overrides and use canonical FHS paths.
            // Never mutate /opt/zapret — treat /opt/zapret* as read-only detection fallbacks only.
            let cfg = PathBuf::from("/etc/zhub");
            let data = PathBuf::from("/var/lib/zhub");
            let zapret = data.join("zapret");
            (cfg, data, zapret)
        } else {
            let cfg = env_path("ZHUB_CONFIG_DIR").unwrap_or_else(|| {
                std::env::var_os("XDG_CONFIG_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(dirs::config_dir)
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("zhub")
            });
            let data = env_path("ZHUB_DATA_DIR").unwrap_or_else(|| {
                std::env::var_os("XDG_DATA_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(dirs::data_local_dir)
                    .unwrap_or_else(|| cfg.clone())
                    .join("zhub")
            });
            let zapret = env_path("ZHUB_ZAPRET_DIR").unwrap_or_else(|| data.join("zapret"));
            (cfg, data, zapret)
        };

        let zapret2_dir =
            env_path("ZHUB_ZAPRET2_DIR").unwrap_or_else(|| base_data.join("zapret2"));
        let lua_dir = zapret2_dir.join("lua");

        Self {
            state_file: base_cfg.join("state.json"),
            secrets_file: base_cfg.join("secrets.json"),
            custom_strategies_dir: base_cfg.join("strategies"),
            zapret_dir,
            zapret2_dir,
            lua_dir,
            lists_dir: base_data.join("lists"),
            fake_dir: base_data.join("fake"),
            backup_dir: base_data.join("backups"),
            config_dir: base_cfg,
            data_dir: base_data,
        }
    }

    pub fn ensure_dirs(&self) -> ZhubResult<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.custom_strategies_dir,
            &self.zapret_dir,
            &self.zapret2_dir,
            &self.lua_dir,
            &self.lists_dir,
            &self.fake_dir,
            &self.backup_dir,
        ] {
            fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(not(windows))]
const SAFE_UNIX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[cfg(not(windows))]
fn terminate_child_gracefully(child: &mut std::process::Child, timeout: Duration) {
    #[cfg(unix)]
    {
        let pid = child.id();
        if pid > 0 && pid <= i32::MAX as u32 {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGTERM);
            }
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = timeout;
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(target_os = "linux")]
fn apply_linux_pdeathsig(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    let parent_pid = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::raise(libc::SIGTERM);
            }
            Ok(())
        });
    }
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn apply_linux_pdeathsig(_cmd: &mut Command) {}

pub struct WinwsProcessGuard {
    child: Option<std::process::Child>,
    #[cfg(windows)]
    job_handle: isize,
    #[cfg(not(windows))]
    fw_guard: Option<crate::linux_fw::LinuxFirewallGuard>,
}

impl WinwsProcessGuard {
    pub(crate) fn exited(&mut self) -> bool {
        self.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }
}

impl Drop for WinwsProcessGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if self.job_handle != 0 {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(
                        self.job_handle as windows_sys::Win32::Foundation::HANDLE,
                    );
                }
                self.job_handle = 0;
            }
        }
        #[cfg(not(windows))]
        {
            if let Some(mut child) = self.child.take() {
                terminate_child_gracefully(&mut child, Duration::from_secs(2));
            }
            if let Some(mut fw) = self.fw_guard.take() {
                fw.teardown();
            }
        }
    }
}

pub struct VpnProcessGuard {
    child: Option<std::process::Child>,
    #[cfg(windows)]
    job_handle: isize,
    awg_binary: Option<PathBuf>,
    awg_tunnel: Option<String>,
}

impl VpnProcessGuard {
    pub(crate) fn exited(&mut self) -> bool {
        self.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }
}

impl Drop for VpnProcessGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if self.job_handle != 0 {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(
                        self.job_handle as windows_sys::Win32::Foundation::HANDLE,
                    );
                }
                self.job_handle = 0;
            }
        }
        #[cfg(not(windows))]
        {
            if let Some(mut child) = self.child.take() {
                terminate_child_gracefully(&mut child, Duration::from_secs(3));
            }
        }
        if let (Some(bin), Some(tunnel)) = (self.awg_binary.take(), self.awg_tunnel.take()) {
            #[cfg(windows)]
            {
                let _ = Command::new(&bin)
                    .args(["/uninstalltunnelservice", &tunnel])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            #[cfg(not(windows))]
            {
                let _ = Command::new(&bin)
                    .args(["down", &tunnel])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

fn atomic_write_bytes_inner(
    path: &Path,
    bytes: &[u8],
    unix_mode: u32,
    strict_chmod: bool,
) -> ZhubResult<()> {
    #[cfg(not(unix))]
    let _ = (unix_mode, strict_chmod);

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zhub-file");
    let pid = std::process::id();
    let rand_id: u64 = rand::thread_rng().gen();
    let tmp_path = parent.join(format!("{file_name}.tmp.{pid}.{rand_id:016x}"));

    let write_res = (|| -> ZhubResult<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(unix_mode);
        }

        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm_res = file.set_permissions(fs::Permissions::from_mode(unix_mode));
            if strict_chmod {
                perm_res?;
            }
        }

        drop(file);

        #[cfg(windows)]
        {
            let mut last_err = None;
            for attempt in 0..5u32 {
                match fs::rename(&tmp_path, path) {
                    Ok(()) => {
                        last_err = None;
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        if attempt < 4 {
                            std::thread::sleep(Duration::from_millis(30 * u64::from(attempt + 1)));
                        }
                    }
                }
            }
            if let Some(err) = last_err {
                // Final fallback if destination exists and rename returned AlreadyExists/PermissionDenied
                if path.exists() {
                    let _ = fs::remove_file(path);
                    fs::rename(&tmp_path, path).map_err(|_| err)?;
                } else {
                    return Err(err.into());
                }
            }
        }

        #[cfg(not(windows))]
        {
            fs::rename(&tmp_path, path)?;
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }

        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8], secret: bool) -> ZhubResult<()> {
    let mode = if secret { 0o600 } else { 0o644 };
    atomic_write_bytes_inner(path, bytes, mode, false)
}

pub fn atomic_write_executable_bytes(path: &Path, bytes: &[u8]) -> ZhubResult<()> {
    atomic_write_bytes_inner(path, bytes, 0o755, true)
}

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null()
            {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut return_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }

    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

pub fn parse_os_release(content: &str) -> (Option<String>, Option<String>) {
    fn unquote_os_release_value(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 {
            if trimmed.starts_with('"') && trimmed.ends_with('"') {
                let inner = &trimmed[1..trimmed.len() - 1];
                let mut out = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(ch) = chars.next() {
                    if ch == '\\' {
                        if let Some(next) = chars.next() {
                            out.push(next);
                        }
                    } else {
                        out.push(ch);
                    }
                }
                return out;
            }
            if trimmed.starts_with('\'') && trimmed.ends_with('\'') {
                return trimmed[1..trimmed.len() - 1].to_string();
            }
        }
        trimmed.to_string()
    }

    let mut id: Option<String> = None;
    let mut pretty_name: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        match key.trim() {
            "ID" => {
                let cleaned = unquote_os_release_value(val).trim().to_ascii_lowercase();
                if !cleaned.is_empty() {
                    id = Some(cleaned);
                }
            }
            "PRETTY_NAME" => {
                let cleaned = unquote_os_release_value(val).trim().to_string();
                if !cleaned.is_empty() {
                    pretty_name = Some(cleaned);
                }
            }
            _ => {}
        }
    }

    (id, pretty_name)
}

pub fn detect_linux_distro() -> (Option<String>, Option<String>) {
    #[cfg(windows)]
    {
        (None, None)
    }

    #[cfg(not(windows))]
    {
        for path in ["/etc/os-release", "/usr/lib/os-release"] {
            if let Ok(content) = fs::read_to_string(path) {
                let parsed = parse_os_release(&content);
                if parsed.0.is_some() || parsed.1.is_some() {
                    return parsed;
                }
            }
        }
        (None, None)
    }
}

#[allow(dead_code)]
fn format_autostart_desktop_entry(exe_path: &str, minimized: bool) -> String {
    let trimmed: String = exe_path
        .trim()
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    let needs_quoting = trimmed.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '\\' | '$' | '`' | '>' | '<' | '~' | '|' | '&' | ';' | '*' | '?' | '#'
                    | '(' | ')'
            )
    });
    let exec_bin = if needs_quoting {
        let mut escaped = String::with_capacity(trimmed.len() + 4);
        escaped.push('"');
        for ch in trimmed.chars() {
            if matches!(ch, '\\' | '"' | '$' | '`') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push('"');
        escaped
    } else {
        trimmed
    };
    let exec_line = if minimized {
        format!("{exec_bin} --minimized")
    } else {
        exec_bin
    };
    format!(
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=zhub\nComment=Zapret & VPN Control Center\nExec={exec_line}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    )
}

#[allow(dead_code)]
fn parse_autostart_desktop_entry(content: &str) -> (bool, bool) {
    let exec_line = content
        .lines()
        .map(str::trim)
        .find(|line| !line.starts_with('#') && line.starts_with("Exec="));
    match exec_line {
        Some(line) if !line["Exec=".len()..].trim().is_empty() => {
            (true, line.contains("--minimized"))
        }
        _ => (false, false),
    }
}

#[cfg(not(windows))]
fn linux_autostart_desktop_path() -> ZhubResult<PathBuf> {
    let config_root = std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::config_dir)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .ok_or_else(|| {
            ZhubError::Platform("Unable to determine XDG config directory for autostart".to_string())
        })?;
    Ok(config_root.join("autostart").join("zhub.desktop"))
}

pub fn get_autostart_status() -> (bool, bool) {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(run_key) = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ,
        ) else {
            return (false, false);
        };
        match run_key.get_value::<String, _>("zhub") {
            Ok(val) if !val.trim().is_empty() => (true, val.contains("--minimized")),
            _ => (false, false),
        }
    }

    #[cfg(not(windows))]
    {
        let Ok(path) = linux_autostart_desktop_path() else {
            return (false, false);
        };
        if !path.is_file() {
            return (false, false);
        }
        match fs::read_to_string(&path) {
            Ok(content) => parse_autostart_desktop_entry(&content),
            Err(_) => (false, false),
        }
    }
}

pub fn set_autostart(enabled: bool, minimized: bool) -> ZhubResult<()> {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (run_key, _) = hkcu
            .create_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_WRITE,
            )
            .map_err(|e| ZhubError::Platform(format!("Failed to open HKCU Run registry key: {e}")))?;

        if enabled {
            let exe = std::env::current_exe().map_err(|e| {
                ZhubError::Platform(format!("Failed to resolve current executable path: {e}"))
            })?;
            let suffix = if minimized { " --minimized" } else { "" };
            let cmd = format!("\"{}\"{}", exe.display(), suffix);
            run_key.set_value("zhub", &cmd).map_err(|e| {
                ZhubError::Platform(format!("Failed to write HKCU Run autostart value: {e}"))
            })?;
        } else if let Err(e) = run_key.delete_value("zhub") {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(ZhubError::Platform(format!(
                    "Failed to delete HKCU Run autostart value: {e}"
                )));
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let path = linux_autostart_desktop_path()?;
        if enabled {
            let exe = std::env::var_os("APPIMAGE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .map(Ok)
                .unwrap_or_else(std::env::current_exe)
                .map_err(|e| {
                    ZhubError::Platform(format!("Failed to resolve current executable path: {e}"))
                })?;
            let entry = format_autostart_desktop_entry(&exe.to_string_lossy(), minimized);
            atomic_write_bytes(&path, entry.as_bytes(), false)?;
        } else if let Err(e) = fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.into());
            }
        }
        Ok(())
    }
}

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn is_nonempty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

fn read_named_version_file(dir: &Path, filename: &str) -> Option<String> {
    let path = dir.join(filename);
    if !is_regular_file(&path) {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn read_version_file(dir: &Path) -> Option<String> {
    read_named_version_file(dir, "zapret_version.txt")
}

fn read_zapret2_version_file(dir: &Path) -> Option<String> {
    read_named_version_file(dir, "zapret2_version.txt")
}

fn check_lua_ready(paths: &AppPaths) -> (bool, Vec<String>) {
    let mut missing = Vec::new();
    for &file in REQUIRED_LUA_FILES {
        let in_local = is_regular_file(&paths.lua_dir.join(file));
        #[cfg(not(windows))]
        let in_system = is_regular_file(&Path::new("/opt/zapret2/lua").join(file));
        #[cfg(windows)]
        let in_system = false;

        if !in_local && !in_system {
            missing.push(file.to_string());
        }
    }
    (missing.is_empty(), missing)
}

#[cfg(windows)]
fn is_image_running(image_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {image_name}");
    let output = Command::new("tasklist")
        .args(["/FI", &filter, "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            stdout.contains(&image_name.to_ascii_lowercase())
        }
        _ => false,
    }
}

#[cfg(windows)]
fn is_winws_running() -> bool {
    is_image_running("winws.exe")
}

#[cfg(windows)]
fn is_winws2_running() -> bool {
    is_image_running("winws2.exe")
}

#[cfg(windows)]
fn vendor_zapret_hint_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        let v = cwd.join("vendor").join("zapret");
        dirs.push(v.clone());
        dirs.push(v.join("binaries").join("windows-x86_64"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let v = parent.join("vendor").join("zapret");
            dirs.push(v.clone());
            dirs.push(v.join("binaries").join("windows-x86_64"));
        }
    }
    dirs
}

pub fn detect_zapret_install(paths: &AppPaths) -> ZapretInstallStatus {
    detect_zapret_install_for_engine(paths, "zapret2")
}

pub fn detect_zapret_install_for_engine(paths: &AppPaths, engine: &str) -> ZapretInstallStatus {
    let active_engine = if engine == "zapret1" {
        "zapret1"
    } else {
        "zapret2"
    };
    let (lua_ready, missing_lua) = check_lua_ready(paths);

    #[cfg(windows)]
    {
        // --- Zapret v1 detection ---
        let mut v1_candidates = vec![
            paths.zapret_dir.clone(),
            paths
                .zapret_dir
                .join("binaries")
                .join("windows-x86_64"),
        ];
        let has_writable_winws = v1_candidates
            .iter()
            .any(|d| is_regular_file(&d.join("winws.exe")));
        if !has_writable_winws {
            v1_candidates.extend(vendor_zapret_hint_dirs());
        }
        let v1_chosen_dir = v1_candidates
            .iter()
            .find(|d| is_regular_file(&d.join("winws.exe")))
            .cloned()
            .unwrap_or_else(|| paths.zapret_dir.clone());

        let mut v1_missing = Vec::new();
        for &file in REQUIRED_WINDOWS_FILES {
            if !is_regular_file(&v1_chosen_dir.join(file)) {
                v1_missing.push(file.to_string());
            }
        }
        let v1_bin = v1_chosen_dir.join("winws.exe");
        let v1_binary_path = if is_regular_file(&v1_bin) {
            v1_bin.to_string_lossy().to_string()
        } else {
            String::new()
        };
        let v1_windivert = is_regular_file(&v1_chosen_dir.join("WinDivert.dll"))
            && is_regular_file(&v1_chosen_dir.join("WinDivert64.sys"));
        let v1_cygwin = is_regular_file(&v1_chosen_dir.join("cygwin1.dll"));
        let v1_installed = v1_missing.is_empty();
        let v1_version = read_version_file(&paths.zapret_dir)
            .or_else(|| read_version_file(&v1_chosen_dir));

        // --- Zapret v2 detection ---
        let v2_candidates = [
            paths.zapret2_dir.clone(),
            paths
                .zapret2_dir
                .join("binaries")
                .join("windows-x86_64"),
        ];
        let v2_chosen_dir = v2_candidates
            .iter()
            .find(|d| is_regular_file(&d.join("winws2.exe")))
            .cloned()
            .unwrap_or_else(|| paths.zapret2_dir.clone());

        let mut v2_missing = Vec::new();
        for &file in REQUIRED_WINDOWS_V2_FILES {
            if !is_regular_file(&v2_chosen_dir.join(file)) {
                v2_missing.push(file.to_string());
            }
        }
        for lua_file in &missing_lua {
            v2_missing.push(format!("lua/{lua_file}"));
        }
        let v2_bin = v2_chosen_dir.join("winws2.exe");
        let v2_binary_path = if is_regular_file(&v2_bin) {
            v2_bin.to_string_lossy().to_string()
        } else {
            String::new()
        };
        let v2_windivert = is_regular_file(&v2_chosen_dir.join("WinDivert.dll"))
            && is_regular_file(&v2_chosen_dir.join("WinDivert64.sys"));
        let v2_cygwin = is_regular_file(&v2_chosen_dir.join("cygwin1.dll"));
        let v2_installed = v2_missing.is_empty() && lua_ready;
        let v2_version = read_zapret2_version_file(&paths.zapret2_dir)
            .or_else(|| read_zapret2_version_file(&v2_chosen_dir));

        let config_exists = is_nonempty_regular_file(&paths.zapret_dir.join("config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret.config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret.conf"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret2.preset"));
        let hostlist_exists = is_regular_file(&paths.lists_dir.join("zapret-hosts-user.txt"))
            || is_regular_file(&paths.lists_dir.join("list-general.txt"))
            || is_regular_file(
                &paths
                    .zapret_dir
                    .join("lists")
                    .join("zapret-hosts-user.txt"),
            );

        let service_active = if active_engine == "zapret2" {
            is_winws2_running()
        } else {
            is_winws_running()
        };

        if active_engine == "zapret2" {
            ZapretInstallStatus {
                engine: "zapret2".to_string(),
                installed: v2_installed,
                installed_version: v2_version.clone(),
                binary_path: v2_binary_path,
                install_dir: paths.zapret2_dir.to_string_lossy().to_string(),
                windivert_found: v2_windivert,
                cygwin_found: v2_cygwin,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v2_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        } else {
            ZapretInstallStatus {
                engine: "zapret1".to_string(),
                installed: v1_installed,
                installed_version: v1_version.clone(),
                binary_path: v1_binary_path,
                install_dir: paths.zapret_dir.to_string_lossy().to_string(),
                windivert_found: v1_windivert,
                cygwin_found: v1_cygwin,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v1_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        }
    }

    #[cfg(not(windows))]
    {
        // --- Zapret v1 detection ---
        let v1_candidates = [
            paths.zapret_dir.join("nfqws"),
            paths.zapret_dir.join("nfq").join("nfqws"),
            PathBuf::from("/opt/zapret/nfq/nfqws"),
            PathBuf::from("/usr/bin/nfqws"),
            PathBuf::from("/usr/local/bin/nfqws"),
        ];
        let v1_found_bin = v1_candidates
            .iter()
            .find(|p| is_executable_file(p))
            .cloned();
        let v1_missing = if v1_found_bin.is_some() {
            Vec::new()
        } else {
            vec!["nfqws".to_string()]
        };
        let v1_installed = v1_missing.is_empty();
        let v1_binary_path = v1_found_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let v1_version = read_version_file(&paths.zapret_dir)
            .or_else(|| read_version_file(Path::new("/opt/zapret")));

        // --- Zapret v2 detection ---
        let v2_candidates = [
            paths.zapret2_dir.join("nfqws2"),
            paths.zapret2_dir.join("nfq2").join("nfqws2"),
            PathBuf::from("/opt/zapret2/nfq2/nfqws2"),
            PathBuf::from("/usr/bin/nfqws2"),
            PathBuf::from("/usr/local/bin/nfqws2"),
        ];
        let v2_found_bin = v2_candidates
            .iter()
            .find(|p| is_executable_file(p))
            .cloned();
        let mut v2_missing = Vec::new();
        if v2_found_bin.is_none() {
            v2_missing.push("nfqws2".to_string());
        }
        for lua_file in &missing_lua {
            v2_missing.push(format!("lua/{lua_file}"));
        }
        let v2_installed = v2_missing.is_empty() && lua_ready;
        let v2_binary_path = v2_found_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let v2_version = read_zapret2_version_file(&paths.zapret2_dir)
            .or_else(|| read_zapret2_version_file(Path::new("/opt/zapret2")));

        let config_exists = is_nonempty_regular_file(Path::new("/opt/zapret/config"))
            || is_nonempty_regular_file(&paths.zapret_dir.join("config"))
            || is_nonempty_regular_file(&paths.zapret2_dir.join("config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret.config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret2.preset"));
        let hostlist_exists = is_regular_file(&paths.lists_dir.join("zapret-hosts-user.txt"))
            || is_regular_file(&paths.lists_dir.join("list-general.txt"))
            || is_regular_file(Path::new("/opt/zapret/ipset/zapret-hosts-user.txt"));

        let service_active = if active_engine == "zapret2" {
            Command::new("systemctl")
                .args(["is-active", "zapret2"])
                .stdin(Stdio::null())
                .output()
                .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "active")
                .unwrap_or(false)
                || Command::new("pgrep")
                    .args(["-x", "nfqws2"])
                    .stdin(Stdio::null())
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
        } else {
            Command::new("systemctl")
                .args(["is-active", "zapret"])
                .stdin(Stdio::null())
                .output()
                .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "active")
                .unwrap_or(false)
                || Command::new("pgrep")
                    .args(["-x", "nfqws"])
                    .stdin(Stdio::null())
                    .output()
                    .map(|o| o.status.success())
                    .unwrap_or(false)
        };

        if active_engine == "zapret2" {
            ZapretInstallStatus {
                engine: "zapret2".to_string(),
                installed: v2_installed,
                installed_version: v2_version.clone(),
                binary_path: v2_binary_path,
                install_dir: paths.zapret2_dir.to_string_lossy().to_string(),
                windivert_found: v2_found_bin.is_some(),
                cygwin_found: true,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v2_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        } else {
            ZapretInstallStatus {
                engine: "zapret1".to_string(),
                installed: v1_installed,
                installed_version: v1_version.clone(),
                binary_path: v1_binary_path,
                install_dir: paths.zapret_dir.to_string_lossy().to_string(),
                windivert_found: v1_installed,
                cygwin_found: true,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v1_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        }
    }
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let names: Vec<String> = if binary.to_ascii_lowercase().ends_with(".exe") {
        vec![binary.to_string()]
    } else {
        vec![format!("{binary}.exe"), binary.to_string()]
    };
    #[cfg(not(windows))]
    let names: Vec<String> = vec![binary.to_string()];

    for dir in std::env::split_paths(&path_var) {
        for name in &names {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn parse_singbox_version_is_supported(version_output: &str) -> bool {
    for line in version_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("sing-box version ") {
            let ver_tok = rest.split_whitespace().next().unwrap_or("");
            let core = ver_tok.split('-').next().unwrap_or(ver_tok);
            let mut parts = core.split('.');
            let major = parts.next().and_then(|s| s.parse::<u32>().ok());
            let minor = parts.next().and_then(|s| s.parse::<u32>().ok());
            if let (Some(maj), Some(min)) = (major, minor) {
                return maj > 1 || (maj == 1 && min >= 12);
            }
        }
    }
    false
}

#[cfg(not(windows))]
fn system_singbox_is_supported(bin: &Path) -> bool {
    Command::new(bin)
        .arg("version")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_singbox_version_is_supported(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or(false)
}

pub fn find_singbox(paths: &AppPaths) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let bin = "sing-box.exe";
        for candidate in [
            paths.data_dir.join("bin").join(bin),
            paths.data_dir.join(bin),
            paths.zapret_dir.join(bin),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        find_in_path("sing-box")
    }

    #[cfg(not(windows))]
    {
        let bin = "sing-box";
        for candidate in [
            paths.data_dir.join("bin").join(bin),
            paths.data_dir.join(bin),
            paths.zapret_dir.join(bin),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }

        let mut system_candidates = Vec::new();
        if let Some(in_path) = find_in_path(bin) {
            system_candidates.push(in_path);
        }
        for fixed in ["/usr/local/bin/sing-box", "/usr/bin/sing-box"] {
            let p = PathBuf::from(fixed);
            if !system_candidates.iter().any(|existing| existing == &p) {
                system_candidates.push(p);
            }
        }
        for candidate in system_candidates {
            if is_executable_file(&candidate) && system_singbox_is_supported(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

pub fn find_openvpn(paths: &AppPaths) -> Option<PathBuf> {
    let bin = if cfg!(windows) {
        "openvpn.exe"
    } else {
        "openvpn"
    };
    for candidate in [
        paths.data_dir.join("bin").join(bin),
        paths.data_dir.join(bin),
    ] {
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    #[cfg(windows)]
    for installed in [r"C:\Program Files\OpenVPN\bin\openvpn.exe",r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe"] {
        if is_executable_file(Path::new(installed)) { return Some(PathBuf::from(installed)); }
    }
    find_in_path("openvpn")
}

pub fn find_amneziawg(paths: &AppPaths) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for candidate in [
            paths.data_dir.join("bin").join("amneziawg.exe"),
            paths.data_dir.join("amneziawg.exe"),
            PathBuf::from(r"C:\Program Files\AmneziaWG\amneziawg.exe"),
            PathBuf::from(r"C:\Program Files (x86)\AmneziaWG\amneziawg.exe"),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        find_in_path("amneziawg")
    }
    #[cfg(not(windows))]
    {
        for candidate in [
            paths.data_dir.join("bin").join("awg-quick"),
            PathBuf::from("/usr/bin/awg-quick"),
            PathBuf::from("/usr/local/bin/awg-quick"),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        find_in_path("awg-quick")
    }
}

pub fn detect_capabilities(paths: &AppPaths) -> Capabilities {
    let install = detect_zapret_install(paths);
    let singbox_found = find_singbox(paths).is_some();
    let openvpn_found = find_openvpn(paths).is_some();
    let amneziawg_found = find_amneziawg(paths).is_some();
    let is_admin = is_elevated();
    let firewall_backend = crate::linux_fw::detect_firewall_backend();

    Capabilities {
        zapret: install.v2_installed || install.v1_installed,
        vpn: singbox_found || openvpn_found || amneziawg_found,
        is_admin,
        daemon_connected: false,
        singbox_found,
        openvpn_found,
        amneziawg_found,
        firewall_backend,
    }
}

#[cfg(windows)]
fn create_kill_on_close_job() -> ZhubResult<isize> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(ZhubError::Platform(
                "CreateJobObjectW failed for winws.exe guard".to_string(),
            ));
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            return Err(ZhubError::Platform(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed".to_string(),
            ));
        }

        Ok(job as isize)
    }
}

/// Check via stdin so invalid config never replaces a running tunnel's file.
/// Do not surface stderr here, since it can quote credentials.
#[cfg(not(test))]
pub(crate) fn check_singbox(paths: &AppPaths, config: &[u8]) -> ZhubResult<()> {
    let bin = find_singbox(paths).ok_or_else(|| ZhubError::NotFound("sing-box".into()))?;
    let mut command = Command::new(bin);
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);
    let mut child = command.args(["check", "-c", "stdin"])
        .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let write = child.stdin.take().expect("piped stdin").write_all(config);
    let status = child.wait()?;
    if write.is_err() || !status.success() {
        return Err(ZhubError::Config("sing-box rejected the VPN profile. Check the profile and sing-box version.".into()));
    }
    Ok(())
}

#[cfg(windows)]
fn scoped_winws_args(
    paths: &AppPaths,
    bin: &Path,
    mut args: Vec<String>,
    scope: Option<&crate::combined::CaptureScope>,
) -> ZhubResult<Vec<String>> {
    let Some(scope) = scope else { return Ok(args) };
    // Ask the installed engine to generate its own filter. --wf-save exits
    // without attaching WinDivert. Both v1 and v2 support --wf-raw.
    let file = paths.config_dir.join(format!("capture-{}.txt", uuid::Uuid::new_v4()));
    let result = Command::new(bin)
        .args(args.iter().filter(|a| a.starts_with("--wf-")))
        .arg(format!("--wf-save={}", file.display()))
        .current_dir(&paths.fake_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    let native = fs::read_to_string(&file);
    let _ = fs::remove_file(file);
    let native = native?;
    if !result.success() || native.trim().is_empty() {
        return Err(ZhubError::Platform("Cannot isolate the VPN adapter from Zapret".into()));
    }
    let raw = scope.windows_filter(&native.replace(['\r', '\n'], " "));
    args.retain(|a| !a.starts_with("--wf-"));
    args.insert(0, format!("--wf-raw={raw}"));
    Ok(args)
}

pub fn start_zapret_process(
    paths: &AppPaths,
    cfg: &ZapretConfig,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    start_zapret_scoped(paths, cfg, None, None)
}

pub(crate) fn start_zapret_scoped(
    paths: &AppPaths,
    cfg: &ZapretConfig,
    scope: Option<&crate::combined::CaptureScope>,
    preset: Option<(&str, &crate::GameSettings)>,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    #[cfg(not(windows))]
    let _ = preset;
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Administrator privileges required for WinDivert/winws.exe".to_string(),
            ));
        }

        // Strictly resolve winws.exe inside paths.zapret_dir (never accept caller-supplied binary path)
        let primary = paths.zapret_dir.join("winws.exe");
        let fallback = paths
            .zapret_dir
            .join("binaries")
            .join("windows-x86_64")
            .join("winws.exe");

        let winws_path = if is_regular_file(&primary) {
            primary
        } else if is_regular_file(&fallback) {
            fallback
        } else {
            return Err(ZhubError::NotFound(format!(
                "winws.exe not found in {}",
                paths.zapret_dir.display()
            )));
        };

        let winws_dir = winws_path
            .parent()
            .ok_or_else(|| ZhubError::Platform("invalid winws.exe parent directory".to_string()))?;

        if !is_regular_file(&winws_dir.join("WinDivert.dll"))
            || !is_regular_file(&winws_dir.join("WinDivert64.sys"))
        {
            return Err(ZhubError::NotFound(
                "WinDivert.dll and WinDivert64.sys not found alongside winws.exe".to_string(),
            ));
        }

        let builtin = match preset {
            Some((id, settings)) => crate::catalog::classic_args(id, cfg, paths, settings)?,
            None => None,
        };
        let args = if let Some(args) = builtin {
            crate::classic::prepare_assets(paths)?;
            args
        } else {
            crate::zapret_config::compile_winws_args(
                cfg, &paths.zapret_dir, &paths.lists_dir, &paths.fake_dir,
            )?
        };

        paths.ensure_dirs()?;
        let args = scoped_winws_args(paths, &winws_path, args, scope)?;
        let log_path = paths.data_dir.join("winws.log");
        let log = File::create(&log_path).ok();
        let stderr_cfg = log.as_ref().and_then(|f| f.try_clone().ok())
            .map(Stdio::from).unwrap_or_else(Stdio::null);
        let logging = log.is_some();
        let stdout_cfg = log.map(Stdio::from).unwrap_or_else(Stdio::null);

        let job_handle = create_kill_on_close_job()?;

        let mut cmd = Command::new(&winws_path);
        cmd.args(&args)
            .current_dir(winws_dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg)
            .creation_flags(CREATE_NO_WINDOW);

        for key in ["SYSTEMROOT", "WINDIR", "PATH"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(job_handle as HANDLE);
                }
                return Err(ZhubError::Platform(format!(
                    "Failed to launch winws.exe: {e}"
                )));
            }
        };

        unsafe {
            let assigned = AssignProcessToJobObject(
                job_handle as HANDLE,
                child.as_raw_handle() as HANDLE,
            );
            if assigned == 0 {
                let _ = child.kill();
                let _ = child.wait();
                windows_sys::Win32::Foundation::CloseHandle(job_handle as HANDLE);
                return Err(ZhubError::Platform(
                    "AssignProcessToJobObject failed for winws.exe".to_string(),
                ));
            }
        }

        // Brief readiness check (250ms) so immediate startup failures surface clearly
        for _ in 0..5 {
            if let Ok(Some(status)) = child.try_wait() {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(job_handle as HANDLE);
                }
                drop(cmd);
                let detail = if logging {
                    winws_failure_detail(&log_path)
                } else {
                    "не удалось создать winws.log".to_owned()
                };
                return Err(ZhubError::Platform(format!(
                    "winws.exe exited immediately with status {status}: {detail}"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Ok(Some(WinwsProcessGuard {
            child: Some(child),
            job_handle,
        }))
    }

    #[cfg(not(windows))]
    {
        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Root privileges required to run nfqws / zapret (enable and start zhub-daemon.service or run as root)"
                    .to_string(),
            ));
        }

        let candidates = [
            paths.zapret_dir.join("nfqws"),
            paths.zapret_dir.join("nfq").join("nfqws"),
            PathBuf::from("/opt/zapret/nfq/nfqws"),
            PathBuf::from("/usr/bin/nfqws"),
            PathBuf::from("/usr/local/bin/nfqws"),
        ];
        let nfqws_path = candidates
            .into_iter()
            .find(|p| is_executable_file(p))
            .ok_or_else(|| {
                ZhubError::NotFound(format!(
                    "nfqws not found in {}, /opt/zapret/nfq, /usr/bin, or /usr/local/bin",
                    paths.zapret_dir.display()
                ))
            })?;

        let args = crate::zapret_config::compile_nfqws_args(
            cfg,
            &paths.lists_dir,
            &paths.fake_dir,
            crate::linux_fw::DEFAULT_NFQUEUE_NUM,
            crate::linux_fw::DEFAULT_DESYNC_FWMARK,
        )?;

        paths.ensure_dirs()?;
        if let Ok(rendered) = crate::zapret_config::render_linux_config(
            cfg,
            &paths.zapret_dir.to_string_lossy(),
        ) {
            let _ = atomic_write_bytes(&paths.zapret_dir.join("config"), rendered.as_bytes(), false);
        }

        let tcp_ports: Vec<String> = cfg
            .nfqws_ports_tcp
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let udp_ports: Vec<String> = cfg
            .nfqws_ports_udp
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let fw_spec = crate::linux_fw::LinuxFirewallSpec {
            qnum: crate::linux_fw::DEFAULT_NFQUEUE_NUM,
            fwmark: crate::linux_fw::DEFAULT_DESYNC_FWMARK,
            tcp_out_ports: tcp_ports.clone(),
            udp_out_ports: udp_ports.clone(),
            tcp_in_ports: if cfg.nfqws_tcp_pkt_in > 0 {
                tcp_ports
            } else {
                Vec::new()
            },
            udp_in_ports: if cfg.nfqws_udp_pkt_in > 0 {
                udp_ports
            } else {
                Vec::new()
            },
            tcp_pkt_out: cfg.nfqws_tcp_pkt_out,
            tcp_pkt_in: cfg.nfqws_tcp_pkt_in,
            udp_pkt_out: cfg.nfqws_udp_pkt_out,
            udp_pkt_in: cfg.nfqws_udp_pkt_in,
            queue_empty_tcp: false,
            disable_ipv6: cfg.disable_ipv6,
            prefer_iptables: cfg.fwtype == "iptables",
            combined: scope.is_some(),
        };
        let fw_guard = crate::linux_fw::LinuxFirewallGuard::install(&fw_spec)?;

        let log_path = paths.data_dir.join("nfqws.log");
        let (stdout_cfg, stderr_cfg) = match File::create(&log_path) {
            Ok(f) => match f.try_clone() {
                Ok(f2) => (Stdio::from(f), Stdio::from(f2)),
                Err(_) => (Stdio::from(f), Stdio::null()),
            },
            Err(_) => (Stdio::null(), Stdio::null()),
        };

        let mut cmd = Command::new(&nfqws_path);
        cmd.args(&args)
            .current_dir(&paths.fake_dir)
            .env_clear()
            .env("PATH", SAFE_UNIX_PATH)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);
        apply_linux_pdeathsig(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| ZhubError::Platform(format!("Failed to launch nfqws: {e}")))?;

        for _ in 0..5 {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&log_path);
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("nfqws exited immediately with status {status}")
                } else {
                    format!("nfqws exited immediately ({status}): {tail}")
                }));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Ok(Some(WinwsProcessGuard {
            child: Some(child),
            fw_guard: Some(fw_guard),
        }))
    }
}

pub fn start_zapret2_process(
    paths: &AppPaths,
    raw_preset: &str,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    start_zapret2_process_with_settings(paths, raw_preset, &crate::types::GameSettings::default())
}

pub fn start_zapret2_process_with_settings(
    paths: &AppPaths,
    raw_preset: &str,
    game_settings: &crate::types::GameSettings,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    start_zapret2_scoped(paths, raw_preset, game_settings, None)
}

#[cfg(any(windows, test))]
fn retry_winws2_start(code: Option<i32>, retried: bool) -> bool {
    code == Some(34) && !retried
}

pub(crate) fn start_zapret2_scoped(
    paths: &AppPaths,
    raw_preset: &str,
    game_settings: &crate::types::GameSettings,
    scope: Option<&crate::combined::CaptureScope>,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    paths.ensure_dirs()?;
    crate::catalog::ensure_zapret2_assets_extracted(
        &paths.lua_dir,
        &paths.lists_dir,
        &paths.fake_dir,
    )?;

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        let args = crate::zapret_config::compile_zapret2_args_with_options(
            raw_preset,
            &paths.lua_dir,
            &paths.lists_dir,
            &paths.fake_dir,
            true,
            game_settings,
        )?;

        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Administrator privileges required for WinDivert/winws2.exe".to_string(),
            ));
        }

        // Strictly resolve winws2.exe inside paths.zapret2_dir
        let primary = paths.zapret2_dir.join("winws2.exe");
        let fallback = paths
            .zapret2_dir
            .join("binaries")
            .join("windows-x86_64")
            .join("winws2.exe");

        let winws2_path = if is_regular_file(&primary) {
            primary
        } else if is_regular_file(&fallback) {
            fallback
        } else {
            return Err(ZhubError::NotFound(format!(
                "winws2.exe not found in {}",
                paths.zapret2_dir.display()
            )));
        };

        let winws2_dir = winws2_path
            .parent()
            .ok_or_else(|| ZhubError::Platform("invalid winws2.exe parent directory".to_string()))?;

        if !is_regular_file(&winws2_dir.join("WinDivert.dll"))
            || !is_regular_file(&winws2_dir.join("WinDivert64.sys"))
        {
            return Err(ZhubError::NotFound(
                "WinDivert.dll and WinDivert64.sys not found alongside winws2.exe".to_string(),
            ));
        }

        let (lua_ready, missing_lua) = check_lua_ready(paths);
        if !lua_ready {
            return Err(ZhubError::NotFound(format!(
                "Missing Zapret 2 Lua scripts in {}: {}",
                paths.lua_dir.display(),
                missing_lua.join(", ")
            )));
        }

        let args = scoped_winws_args(paths, &winws2_path, args, scope)?;
        let log_path = paths.data_dir.join("winws2.log");
        let (stdout_cfg, stderr_cfg) = match File::create(&log_path) {
            Ok(f) => match f.try_clone() {
                Ok(f2) => (Stdio::from(f), Stdio::from(f2)),
                Err(_) => (Stdio::from(f), Stdio::null()),
            },
            Err(_) => (Stdio::null(), Stdio::null()),
        };

        let mut cmd = Command::new(&winws2_path);
        cmd.args(&args)
            .current_dir(&paths.fake_dir)
            .env_clear()
            .env("EXEDIR", &paths.fake_dir)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg)
            .creation_flags(CREATE_NO_WINDOW);

        for key in ["SYSTEMROOT", "WINDIR", "PATH"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }

        let mut guard = WinwsProcessGuard {
            child: None,
            job_handle: create_kill_on_close_job()?,
        };
        let mut retried = false;
        'launch: loop {
            let child = cmd.spawn().map_err(|e| {
                ZhubError::Platform(format!("Failed to launch winws2.exe: {e}"))
            })?;
            let handle = guard.job_handle as HANDLE;
            let child = guard.child.insert(child);
            if unsafe { AssignProcessToJobObject(handle, child.as_raw_handle() as HANDLE) } == 0 {
                return Err(ZhubError::Platform(
                    "AssignProcessToJobObject failed for winws2.exe".to_string(),
                ));
            }

            for _ in 0..5 {
                if let Some(status) = child.try_wait()? {
                    if retry_winws2_start(status.code(), retried) {
                        retried = true;
                        std::thread::sleep(Duration::from_millis(750));
                        continue 'launch;
                    }
                    let detail = read_log_tail(&log_path);
                    let detail = if detail.is_empty() {
                        format!("see {}", log_path.display())
                    } else {
                        detail.chars().take(300).collect()
                    };
                    return Err(ZhubError::Platform(format!(
                        "winws2.exe exited immediately with status {status}: {detail}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            return Ok(Some(guard));
        }
    }

    #[cfg(not(windows))]
    {
        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Root privileges required to run nfqws2 / zapret2 (enable and start zhub-daemon.service or run as root)"
                    .to_string(),
            ));
        }

        let (lua_ready, missing_lua) = check_lua_ready(paths);
        if !lua_ready {
            return Err(ZhubError::NotFound(format!(
                "Missing Zapret 2 Lua scripts in {}: {}",
                paths.lua_dir.display(),
                missing_lua.join(", ")
            )));
        }

        let plan = crate::zapret_config::compile_zapret2_plan(
            raw_preset,
            &paths.lua_dir,
            &paths.lists_dir,
            &paths.fake_dir,
            false,
            game_settings,
        )?;

        let parsed_qnum = plan
            .args
            .iter()
            .filter_map(|a| a.strip_prefix("--qnum="))
            .filter_map(|v| v.parse::<u16>().ok())
            .last();
        let parsed_fwmark = plan
            .args
            .iter()
            .filter_map(|a| a.strip_prefix("--fwmark="))
            .filter_map(|v| {
                let raw = v.trim();
                let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    raw.parse::<u32>().ok()
                };
                parsed.filter(|&m| m != 0)
            })
            .last();

        let effective_qnum = parsed_qnum.unwrap_or(crate::linux_fw::DEFAULT_NFQUEUE_NUM);
        let effective_fwmark = parsed_fwmark.unwrap_or(crate::linux_fw::DEFAULT_DESYNC_FWMARK);

        let mut args = Vec::with_capacity(plan.args.len() + 2);
        if parsed_qnum.is_none() {
            args.push(format!("--qnum={effective_qnum}"));
        }
        if parsed_fwmark.is_none() {
            args.push(format!("--fwmark=0x{effective_fwmark:x}"));
        }
        args.extend(
            plan.args
                .iter()
                .filter(|a| {
                    !(a.starts_with("--qnum=") && parsed_qnum.is_none())
                        && !(a.starts_with("--fwmark=") && parsed_fwmark.is_none())
                })
                .cloned(),
        );

        // Write rendered shell-quoted NFQWS2_OPT for service/debugging visibility
        let opt_body = args
            .iter()
            .map(|a| crate::zapret_config::shell_quote_opt_arg(a))
            .collect::<Vec<_>>()
            .join("\n");
        let outer_quote = if opt_body.contains('\'') { '"' } else { '\'' };
        let rendered_opt = format!(
            "# Generated by zhub (zapret2)\nNFQWS2_ENABLE=1\nNFQWS2_OPT={outer_quote}\n{opt_body}\n{outer_quote}\n"
        );
        let cfg_path = paths.zapret2_dir.join("config");
        atomic_write_bytes(&cfg_path, rendered_opt.as_bytes(), false)?;

        let candidates = [
            paths.zapret2_dir.join("nfqws2"),
            paths.zapret2_dir.join("nfq2").join("nfqws2"),
            PathBuf::from("/opt/zapret2/nfq2/nfqws2"),
            PathBuf::from("/usr/bin/nfqws2"),
            PathBuf::from("/usr/local/bin/nfqws2"),
        ];
        let nfqws2_path = candidates
            .into_iter()
            .find(|p| is_executable_file(p))
            .ok_or_else(|| {
                ZhubError::NotFound(format!(
                    "nfqws2 not found in {}, /opt/zapret2/nfq2, /usr/bin, or /usr/local/bin",
                    paths.zapret2_dir.display()
                ))
            })?;

        let tcp_in_ports = if plan.tcp_in_ports.is_empty() {
            plan.tcp_out_ports.clone()
        } else {
            plan.tcp_in_ports.clone()
        };
        let udp_in_ports = plan.udp_in_ports.clone();
        let udp_pkt_in = if udp_in_ports.is_empty() { 0 } else { 3 };
        let fw_spec = crate::linux_fw::LinuxFirewallSpec {
            qnum: effective_qnum,
            fwmark: effective_fwmark,
            tcp_out_ports: plan.tcp_out_ports,
            udp_out_ports: plan.udp_out_ports,
            tcp_in_ports,
            udp_in_ports,
            tcp_pkt_out: 9,
            tcp_pkt_in: 3,
            udp_pkt_out: 9,
            udp_pkt_in,
            queue_empty_tcp: plan.queue_empty_tcp,
            disable_ipv6: false,
            prefer_iptables: false,
            combined: scope.is_some(),
        };
        let fw_guard = crate::linux_fw::LinuxFirewallGuard::install(&fw_spec)?;

        let log_path = paths.data_dir.join("nfqws2.log");
        let (stdout_cfg, stderr_cfg) = match File::create(&log_path) {
            Ok(f) => match f.try_clone() {
                Ok(f2) => (Stdio::from(f), Stdio::from(f2)),
                Err(_) => (Stdio::from(f), Stdio::null()),
            },
            Err(_) => (Stdio::null(), Stdio::null()),
        };

        let mut cmd = Command::new(&nfqws2_path);
        cmd.args(&args)
            .current_dir(&paths.fake_dir)
            .env_clear()
            .env("PATH", SAFE_UNIX_PATH)
            .env("EXEDIR", &paths.fake_dir)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);
        apply_linux_pdeathsig(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| ZhubError::Platform(format!("Failed to launch nfqws2: {e}")))?;

        for _ in 0..5 {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&log_path);
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("nfqws2 exited immediately with status {status}")
                } else {
                    format!("nfqws2 exited immediately ({status}): {tail}")
                }));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Ok(Some(WinwsProcessGuard {
            child: Some(child),
            fw_guard: Some(fw_guard),
        }))
    }
}

pub fn stop_zapret_process(
    guard: &mut Option<WinwsProcessGuard>,
    _paths: &AppPaths,
) -> ZhubResult<()> {
    // Drops guard -> kills managed child & tears down firewall/Job Object
    let had_guard = guard.is_some();
    *guard = None;
    // Unit tests use isolated managers and must never stop desktop processes or services.
    if cfg!(test) {
        return Ok(());
    }

    #[cfg(windows)]
    {
        if !had_guard {
            for image in ["winws2.exe", "winws.exe"] {
                if is_image_running(image) {
                    let _ = Command::new("taskkill")
                        .args(["/F", "/IM", image])
                        .creation_flags(CREATE_NO_WINDOW)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        if !had_guard {
            for svc in ["zapret2.service", "zapret.service"] {
                let _ = Command::new("systemctl")
                    .args(["stop", svc])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            for proc_name in ["nfqws2", "nfqws"] {
                let _ = Command::new("pkill")
                    .args(["-TERM", "-x", proc_name])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        crate::linux_fw::cleanup_stale_firewall();
    }

    Ok(())
}

fn strip_ansi_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

// Keep the latest failed start even when a scan immediately starts another preset.
#[cfg(any(windows, test))]
fn winws_failure_detail(path: &Path) -> String {
    use std::io::{Read, Seek, SeekFrom};
    let read_tail = || -> std::io::Result<Vec<u8>> {
        let mut file = File::open(path)?;
        let offset = file.metadata()?.len().saturating_sub(8192);
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.take(8192).read_to_end(&mut bytes)?;
        Ok(bytes)
    };
    let Ok(bytes) = read_tail() else {
        return "не удалось прочитать winws.log".to_owned();
    };
    let text = strip_ansi_escapes(&String::from_utf8_lossy(&bytes));
    let text = text.trim();
    let _ = atomic_write_bytes(&path.with_file_name("winws-last-error.log"), text.as_bytes(), false);
    if text.is_empty() {
        return "winws.log пуст".to_owned();
    }
    let mut lines = text.lines().rev().filter(|line| !line.trim().is_empty());
    let last = lines.next().unwrap_or_default();
    let detail = lines.find(|line| {
        let line = line.to_ascii_lowercase();
        ["error", "failed", "invalid", "cannot", "unknown", "not found"]
            .iter().any(|word| line.contains(*word))
    });
    let summary = match detail {
        Some(reason) if reason != last => format!("{last} | {reason}"),
        _ => last.to_owned(),
    };
    summary.chars().take(320).collect()
}

#[cfg_attr(all(windows, test), allow(dead_code))]
fn read_log_tail(log_path: &Path) -> String {
    fs::read_to_string(log_path)
        .ok()
        .map(|s| {
            strip_ansi_escapes(&s)
                .lines()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default()
}

#[cfg_attr(windows, allow(dead_code))]
fn ovpn_config_has_dev_directive(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            return false;
        }
        trimmed
            .split_whitespace()
            .next()
            .map(|tok| tok.eq_ignore_ascii_case("dev"))
            .unwrap_or(false)
    })
}

#[cfg_attr(windows, allow(dead_code))]
fn awg_config_has_dns_directive(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            return false;
        }
        trimmed
            .split_once('=')
            .map(|(k, v)| k.trim().eq_ignore_ascii_case("dns") && !v.trim().is_empty())
            .unwrap_or(false)
    })
}

#[cfg(all(not(windows), not(test)))]
fn has_resolvconf() -> bool {
    for candidate in ["/usr/bin/resolvconf", "/sbin/resolvconf", "/usr/sbin/resolvconf"] {
        if is_executable_file(Path::new(candidate)) {
            return true;
        }
    }
    find_in_path("resolvconf").is_some()
}

#[cfg(not(windows))]
fn find_ip_binary() -> PathBuf {
    for candidate in ["/usr/bin/ip", "/sbin/ip", "/usr/sbin/ip"] {
        let p = PathBuf::from(candidate);
        if is_executable_file(&p) {
            return p;
        }
    }
    find_in_path("ip").unwrap_or_else(|| PathBuf::from("ip"))
}

pub fn start_vpn_process(
    paths: &AppPaths,
    profile_kind: &str,
) -> ZhubResult<Option<VpnProcessGuard>> {
    #[cfg(test)]
    {
        let _ = (paths, profile_kind);
        return Ok(None);
    }

    #[cfg(not(test))]
    {
        #[cfg(not(windows))]
        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Root privileges required to start VPN tunnels (enable and start zhub-daemon.service or run as root)."
                    .to_string(),
            ));
        }

        if profile_kind.eq_ignore_ascii_case("amneziawg") {
            let bin = find_amneziawg(paths).ok_or_else(|| {
                #[cfg(windows)]
                let msg = "AmneziaWG не установлен. Установите официальный AmneziaWG клиент (amnezia-vpn/amneziawg-windows-client) для подключения AmneziaWG-профилей.";
                #[cfg(not(windows))]
                let msg = "AmneziaWG не установлен. Установите amneziawg-tools (в Arch Linux: AUR amneziawg-tools и amneziawg-dkms) для подключения AmneziaWG-профилей.";
                ZhubError::NotFound(msg.to_string())
            })?;
            let cfg_path = paths.config_dir.join("zhub-awg.conf");
            if !cfg_path.is_file() {
                return Err(ZhubError::Config("Missing zhub-awg.conf runtime config".to_string()));
            }
            #[cfg(windows)]
            {
                if !is_elevated() {
                    return Err(ZhubError::Platform(
                        "Для запуска туннеля AmneziaWG требуются права администратора.".to_string(),
                    ));
                }
                let _ = Command::new(&bin)
                    .args(["/uninstalltunnelservice", "zhub-awg"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let output = Command::new(&bin)
                    .args(["/installtunnelservice", &cfg_path.to_string_lossy()])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| ZhubError::Platform(format!("failed to start AmneziaWG: {e}")))?;
                if !output.status.success() {
                    let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    return Err(ZhubError::Platform(if err_msg.is_empty() {
                        format!("AmneziaWG tunnel service failed ({})", output.status)
                    } else {
                        format!("AmneziaWG tunnel failed: {err_msg}")
                    }));
                }
                return Ok(Some(VpnProcessGuard {
                    child: None,
                    job_handle: 0,
                    awg_binary: Some(bin),
                    awg_tunnel: Some("zhub-awg".to_string()),
                }));
            }
            #[cfg(not(windows))]
            {
                let cfg_text = fs::read_to_string(&cfg_path).unwrap_or_default();
                let needs_resolvconf = awg_config_has_dns_directive(&cfg_text);
                if needs_resolvconf && !has_resolvconf() {
                    return Err(ZhubError::Platform(
                        "AmneziaWG config specifies DNS =, but `resolvconf` is missing. Install `openresolv` or `systemd-resolvconf` (Arch Linux: `sudo pacman -S openresolv` or `sudo pacman -S systemd-resolvconf`)."
                            .to_string(),
                    ));
                }

                let cfg_str = cfg_path.to_string_lossy().to_string();
                // Clean up any stale zhub-awg tunnel before bringing the interface up
                let _ = Command::new(&bin)
                    .args(["down", &cfg_str])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let ip_bin = find_ip_binary();
                let _ = Command::new(ip_bin)
                    .args(["link", "delete", "dev", "zhub-awg"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();

                let output = Command::new(&bin)
                    .args(["up", &cfg_str])
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| ZhubError::Platform(format!("failed to start awg-quick: {e}")))?;
                if !output.status.success() {
                    let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
                    if err_msg.to_ascii_lowercase().contains("resolvconf") {
                        return Err(ZhubError::Platform(format!(
                            "awg-quick up failed (missing resolvconf — install `pacman -S openresolv` or `systemd-resolvconf`): {err_msg}"
                        )));
                    }
                    return Err(ZhubError::Platform(format!("awg-quick up failed: {err_msg}")));
                }
                return Ok(Some(VpnProcessGuard {
                    child: None,
                    awg_binary: Some(bin),
                    awg_tunnel: Some(cfg_str),
                }));
            }
        }

        let is_ovpn = profile_kind.eq_ignore_ascii_case("openvpn");
        let (bin_path, args, log_path, label) = if is_ovpn {
            let bin = find_openvpn(paths).ok_or_else(|| {
                ZhubError::NotFound(
                    "OpenVPN binary not found. Install openvpn to use OpenVPN profiles."
                        .to_string(),
                )
            })?;
            let cfg_path = paths.config_dir.join("openvpn.ovpn");
            if !cfg_path.is_file() {
                return Err(ZhubError::Config("Missing openvpn.ovpn runtime config".to_string()));
            }
            #[cfg_attr(windows, allow(unused_mut))]
            let mut ovpn_args = vec![
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
            ];
            #[cfg(not(windows))]
            {
                let ovpn_text = fs::read_to_string(&cfg_path).unwrap_or_default();
                if !ovpn_config_has_dev_directive(&ovpn_text) {
                    ovpn_args.push("--dev".to_string());
                    ovpn_args.push("tun".to_string());
                    ovpn_args.push("--dev-type".to_string());
                    ovpn_args.push("tun".to_string());
                }
            }
            (
                bin,
                ovpn_args,
                paths.data_dir.join("openvpn.log"),
                "openvpn",
            )
        } else {
            let bin = find_singbox(paths).ok_or_else(|| {
                #[cfg(windows)]
                let msg = "sing-box binary not found. Install sing-box (or place sing-box.exe in zhub data/bin) to use VPN mode.";
                #[cfg(not(windows))]
                let msg = "sing-box 1.12+ binary not found. Install sing-box 1.12+ via zhub (or place sing-box in data/bin) to use VPN mode.";
                ZhubError::NotFound(msg.to_string())
            })?;
            let cfg_path = paths.config_dir.join("sing-box.json");
            if !cfg_path.is_file() {
                return Err(ZhubError::Config("Missing sing-box.json runtime config".to_string()));
            }
            (
                bin,
                vec![
                    "--disable-color".to_string(),
                    "run".to_string(),
                    "-c".to_string(),
                    cfg_path.to_string_lossy().to_string(),
                ],
                paths.data_dir.join("sing-box.log"),
                "sing-box",
            )
        };

        let _ = fs::create_dir_all(&paths.data_dir);
        let stdout_log = File::create(&log_path).ok();
        let stderr_log = stdout_log.as_ref().and_then(|f| f.try_clone().ok());

        let mut cmd = Command::new(&bin_path);
        cmd.args(&args)
            .current_dir(&paths.data_dir)
            .stdin(Stdio::null());
        if let Some(f) = stdout_log {
            cmd.stdout(Stdio::from(f));
        } else {
            cmd.stdout(Stdio::null());
        }
        if let Some(f) = stderr_log {
            cmd.stderr(Stdio::from(f));
        } else {
            cmd.stderr(Stdio::null());
        }

        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

            cmd.creation_flags(CREATE_NO_WINDOW);
            let mut child = cmd.spawn().map_err(|e| {
                ZhubError::Platform(format!("failed to start {label}: {e}"))
            })?;
            let job = create_kill_on_close_job().unwrap_or(0);
            if job != 0 {
                unsafe {
                    let _ = AssignProcessToJobObject(job as HANDLE, child.as_raw_handle() as HANDLE);
                }
            }
            std::thread::sleep(Duration::from_millis(600));
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&log_path);
                let _ = VpnProcessGuard {
                    child: Some(child),
                    job_handle: job,
                    awg_binary: None,
                    awg_tunnel: None,
                };
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("{label} exited immediately with status {status}")
                } else {
                    format!("{label} exited immediately ({status}): {tail}")
                }));
            }
            Ok(Some(VpnProcessGuard {
                child: Some(child),
                job_handle: job,
                awg_binary: None,
                awg_tunnel: None,
            }))
        }

        #[cfg(not(windows))]
        {
            cmd.env_clear().env("PATH", SAFE_UNIX_PATH);
            apply_linux_pdeathsig(&mut cmd);

            let mut child = cmd.spawn().map_err(|e| {
                ZhubError::Platform(format!("failed to start {label}: {e}"))
            })?;
            std::thread::sleep(Duration::from_millis(600));
            if let Ok(Some(status)) = child.try_wait() {
                let tail = read_log_tail(&log_path);
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("{label} exited immediately with status {status}")
                } else {
                    format!("{label} exited immediately ({status}): {tail}")
                }));
            }
            Ok(Some(VpnProcessGuard {
                child: Some(child),
                awg_binary: None,
                awg_tunnel: None,
            }))
        }
    }
}

pub fn stop_vpn_process(guard: &mut Option<VpnProcessGuard>) -> ZhubResult<()> {
    *guard = None;
    Ok(())
}

fn format_hostlist(domains: &[String]) -> String {
    let mut seen = HashSet::new();
    let mut lines = Vec::new();
    for raw in domains {
        let cleaned = raw.trim().to_ascii_lowercase();
        if cleaned.is_empty()
            || cleaned.starts_with('#')
            || cleaned.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            continue;
        }
        if seen.insert(cleaned.clone()) {
            lines.push(cleaned);
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }
}

pub fn write_hostlists(
    paths: &AppPaths,
    custom_domains: &[String],
    exclude_domains: &[String],
) -> ZhubResult<()> {
    fs::create_dir_all(&paths.lists_dir)?;
    let custom_text = format_hostlist(custom_domains);
    let exclude_text = format_hostlist(exclude_domains);

    atomic_write_bytes(
        &paths.lists_dir.join("zapret-hosts-user.txt"),
        custom_text.as_bytes(),
        false,
    )?;
    atomic_write_bytes(
        &paths.lists_dir.join("zapret-hosts-user-exclude.txt"),
        exclude_text.as_bytes(),
        false,
    )?;
    Ok(())
}

pub fn read_hostlist_file(path: &Path) -> Vec<String> {
    if !is_regular_file(path) {
        return Vec::new();
    }
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    if meta.len() > 4 * 1024 * 1024 {
        return Vec::new();
    }
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

#[cfg(windows)]
const SKIP_EXE_PREFIXES: &[&str] = &[
    "unins",
    "uninstall",
    "setup",
    "update",
    "updater",
    "crash",
    "helper",
    "vc_redist",
];

#[cfg(windows)]
fn expand_win_env_vars(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var_name = &after[..end];
            if !var_name.is_empty() {
                if let Ok(val) = std::env::var(var_name) {
                    result.push_str(&val);
                } else {
                    result.push('%');
                    result.push_str(var_name);
                    result.push('%');
                }
            }
            rest = &after[end + 1..];
        } else {
            result.push('%');
            rest = after;
        }
    }
    result.push_str(rest);
    result
}

#[cfg(windows)]
fn clean_win_exe_path(raw: &str) -> Option<String> {
    let mut text = raw.trim();
    if text.is_empty() {
        return None;
    }
    let extracted = if let Some(after_quote) = text.strip_prefix('"') {
        if let Some(end) = after_quote.find('"') {
            &after_quote[..end]
        } else {
            after_quote.trim_end_matches('"')
        }
    } else {
        // Strip icon index `,0` or trailing args after `.exe`
        let lower = text.to_ascii_lowercase();
        if let Some(pos) = lower.find(".exe") {
            let end = pos + 4;
            let tail = &text[end..];
            if tail.is_empty()
                || tail.starts_with(',')
                || tail.starts_with(' ')
                || tail.starts_with('\t')
            {
                &text[..end]
            } else {
                text.split(',').next().unwrap_or(text).trim()
            }
        } else {
            text.split(',').next().unwrap_or(text).trim()
        }
    };

    let expanded = expand_win_env_vars(extracted);
    text = expanded.trim();
    if !text.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let bytes = text.as_bytes();
    let is_abs = text.starts_with("\\\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'));
    if !is_abs {
        return None;
    }
    Some(text.to_string())
}

#[cfg(windows)]
fn pick_exe_from_install_location(install_loc: &str, display_name: &str) -> Option<String> {
    let cleaned = expand_win_env_vars(install_loc.trim().trim_matches('"'));
    let folder = PathBuf::from(cleaned.trim());
    if !folder.is_dir() {
        return None;
    }
    let entries = fs::read_dir(&folder).ok()?;
    let mut candidates = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let ext_ok = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if !ext_ok {
            continue;
        }
        let stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if SKIP_EXE_PREFIXES.iter().any(|pfx| stem.starts_with(pfx)) {
            continue;
        }
        candidates.push(p);
    }
    if candidates.is_empty() {
        return None;
    }

    let norm_name: String = display_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();

    if !norm_name.is_empty() {
        for cand in &candidates {
            let stem: String = cand
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .map(|c| c.to_ascii_lowercase())
                .collect();
            if !stem.is_empty() && norm_name.contains(&stem) {
                return Some(cand.to_string_lossy().to_string());
            }
        }
    }

    if candidates.len() == 1 {
        return Some(candidates[0].to_string_lossy().to_string());
    }
    None
}

fn tokenize_desktop_exec(exec_line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = exec_line.chars().peekable();
    let mut in_double = false;
    let mut in_single = false;

    while let Some(ch) = chars.next() {
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            current.push(chars.next().unwrap());
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                }
                other => current.push(other),
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                other => current.push(other),
            }
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub fn parse_desktop_entry_exec(content: &str) -> Option<String> {
    let mut in_desktop_entry = false;
    let mut try_exec = String::new();
    let mut exec_line = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "TryExec" if try_exec.is_empty() => try_exec = val.to_string(),
            "Exec" if exec_line.is_empty() => exec_line = val.to_string(),
            _ => {}
        }
    }

    if !try_exec.is_empty() {
        let unquoted = try_exec
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                try_exec
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(&try_exec)
            .trim();
        if !unquoted.is_empty() {
            return Some(unquoted.to_string());
        }
    }

    if exec_line.is_empty() {
        return None;
    }

    let tokens = tokenize_desktop_exec(&exec_line);
    let mut idx = 0usize;
    if let Some(first) = tokens.first() {
        if first == "env" || first.ends_with("/env") {
            idx += 1;
            while idx < tokens.len() {
                let tok = &tokens[idx];
                if tok == "--" {
                    idx += 1;
                    break;
                }
                if tok == "-u" || tok == "-C" {
                    idx += 2;
                    continue;
                }
                if tok.starts_with('-') || tok.contains('=') {
                    idx += 1;
                    continue;
                }
                break;
            }
        }
    }

    tokens
        .get(idx)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub fn list_installed_apps() -> Vec<InstalledApp> {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;

        let roots = [
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "hklm",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                "hklm-wow64",
            ),
            (
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "hkcu",
            ),
        ];

        let mut apps = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut seen_names: HashSet<String> = HashSet::new();

        for (hive, subkey_path, source) in roots {
            let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(subkey_path, KEY_READ)
            else {
                continue;
            };
            for subkey_name in root.enum_keys().flatten() {
                let Ok(child) = root.open_subkey_with_flags(&subkey_name, KEY_READ) else {
                    continue;
                };
                let Ok(display_name) = child.get_value::<String, _>("DisplayName") else {
                    continue;
                };
                let name = display_name.trim().to_string();
                if name.is_empty() {
                    continue;
                }
                if child.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                    continue;
                }
                if child
                    .get_value::<String, _>("ParentKeyName")
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
                {
                    continue;
                }
                let release_type = child
                    .get_value::<String, _>("ReleaseType")
                    .unwrap_or_default();
                if matches!(
                    release_type.trim(),
                    "Update" | "Hotfix" | "Security Update"
                ) {
                    continue;
                }

                let display_icon = child
                    .get_value::<String, _>("DisplayIcon")
                    .unwrap_or_default();
                let install_loc = child
                    .get_value::<String, _>("InstallLocation")
                    .unwrap_or_default();

                let mut exe_path = clean_win_exe_path(&display_icon);
                if let Some(ref p) = exe_path {
                    let fname = Path::new(p)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if SKIP_EXE_PREFIXES.iter().any(|pfx| fname.starts_with(pfx)) {
                        exe_path = None;
                    }
                }
                if exe_path.is_none() && !install_loc.trim().is_empty() {
                    exe_path = pick_exe_from_install_location(&install_loc, &name);
                }

                let (process, path, detected_process) = if let Some(ref p) = exe_path {
                    let lower_path = p.to_ascii_lowercase();
                    if !seen_paths.insert(lower_path) {
                        continue;
                    }
                    let proc_name = Path::new(p)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string();
                    (proc_name, p.clone(), true)
                } else {
                    let lower_name = name.to_ascii_lowercase();
                    if !seen_names.insert(lower_name) {
                        continue;
                    }
                    (String::new(), install_loc.trim().to_string(), false)
                };

                let icon = display_icon
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .to_string();

                apps.push(InstalledApp {
                    name,
                    process,
                    path,
                    icon,
                    detected_process,
                    source: source.to_string(),
                });
            }
        }

        apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        apps
    }

    #[cfg(not(windows))]
    {
        let mut dirs_to_scan: Vec<PathBuf> = Vec::new();
        let mut push_dir = |dir: PathBuf| {
            if !dirs_to_scan.iter().any(|existing| existing == &dir) {
                dirs_to_scan.push(dir);
            }
        };

        if let Ok(xdg_data_home) = std::env::var("XDG_DATA_HOME") {
            if !xdg_data_home.trim().is_empty() {
                push_dir(PathBuf::from(xdg_data_home.trim()).join("applications"));
            }
        }
        if let Some(home) = dirs::home_dir() {
            push_dir(home.join(".local/share/applications"));
            push_dir(home.join(".local/share/flatpak/exports/share/applications"));
        }
        if let Ok(xdg_data_dirs) = std::env::var("XDG_DATA_DIRS") {
            for entry in xdg_data_dirs.split(':') {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    push_dir(PathBuf::from(trimmed).join("applications"));
                }
            }
        }
        push_dir(PathBuf::from("/usr/local/share/applications"));
        push_dir(PathBuf::from("/usr/share/applications"));
        push_dir(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
        push_dir(PathBuf::from("/var/lib/snapd/desktop/applications"));

        let mut apps = Vec::new();
        let mut seen = HashSet::new();

        for dir in dirs_to_scan {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(content) = fs::read_to_string(&path) else {
                    continue;
                };
                let mut in_desktop_entry = false;
                let mut app_type = String::new();
                let mut name = String::new();
                let mut icon = String::new();
                let mut hidden = false;
                let mut no_display = false;
                let mut terminal = false;

                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if trimmed.starts_with('[') && trimmed.ends_with(']') {
                        in_desktop_entry = trimmed == "[Desktop Entry]";
                        continue;
                    }
                    if !in_desktop_entry {
                        continue;
                    }
                    let Some((k, v)) = trimmed.split_once('=') else {
                        continue;
                    };
                    let key = k.trim();
                    let val = v.trim();
                    match key {
                        "Type" => app_type = val.to_string(),
                        "Name" if name.is_empty() => name = val.to_string(),
                        "Icon" => icon = val.to_string(),
                        "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
                        "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
                        "Terminal" => terminal = val.eq_ignore_ascii_case("true"),
                        _ => {}
                    }
                }

                if app_type != "Application" || hidden || no_display || terminal || name.is_empty()
                {
                    continue;
                }

                let raw_bin = parse_desktop_entry_exec(&content).unwrap_or_default();
                let resolved_path = if raw_bin.is_empty() {
                    None
                } else if raw_bin.contains('/') {
                    let p = PathBuf::from(&raw_bin);
                    fs::canonicalize(&p).ok().or(Some(p))
                } else {
                    find_in_path(&raw_bin)
                        .map(|p| fs::canonicalize(&p).unwrap_or(p))
                        .or_else(|| Some(PathBuf::from(&raw_bin)))
                };
                let effective_path = resolved_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|| raw_bin.clone());
                let bin_name = resolved_path
                    .as_deref()
                    .unwrap_or_else(|| Path::new(&raw_bin))
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();

                let skip_generic = matches!(
                    bin_name.as_str(),
                    "" | "flatpak" | "snap" | "sh" | "bash" | "python" | "python3" | "electron"
                );
                let detected_process = !skip_generic;
                let process = if detected_process {
                    bin_name
                } else {
                    String::new()
                };

                let dedup_key = if !process.is_empty() {
                    process.to_ascii_lowercase()
                } else {
                    name.to_ascii_lowercase()
                };
                if !seen.insert(dedup_key) {
                    continue;
                }

                apps.push(InstalledApp {
                    name,
                    process,
                    path: effective_path,
                    icon,
                    detected_process,
                    source: "desktop".to_string(),
                });
            }
        }

        apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        apps
    }
}

pub async fn diagnose_installation(paths: &AppPaths) -> DiagnosticReport {
    diagnose_installation_for_engine(paths, "zapret2").await
}

pub async fn diagnose_installation_for_engine(paths: &AppPaths, engine: &str) -> DiagnosticReport {
    let install = detect_zapret_install_for_engine(paths, engine);
    let caps = detect_capabilities(paths);

    let fake_bin_count = fs::read_dir(&paths.fake_dir)
        .ok()
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    let p = e.path();
                    is_regular_file(&p)
                        && p.extension()
                            .and_then(|ext| ext.to_str())
                            .map(|ext| ext.eq_ignore_ascii_case("bin"))
                            .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0);

    let mut items = Vec::new();

    items.push(DiagnosticItem {
        id: "zapret_install".to_string(),
        label: "Zapret binaries".to_string(),
        ok: install.installed,
        detail: if install.installed {
            format!(
                "Installed at {}{}",
                install.binary_path,
                install
                    .installed_version
                    .as_deref()
                    .map(|v| format!(" ({v})"))
                    .unwrap_or_default()
            )
        } else {
            format!("Missing required files: {}", install.missing_files.join(", "))
        },
        severity: if install.installed {
            "ok".to_string()
        } else {
            "error".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "driver".to_string(),
        label: if cfg!(windows) {
            "WinDivert driver".to_string()
        } else {
            "nfqws engine".to_string()
        },
        ok: install.windivert_found,
        detail: if install.windivert_found {
            if cfg!(windows) {
                "WinDivert.dll and WinDivert64.sys found".to_string()
            } else {
                "nfqws binary found".to_string()
            }
        } else if cfg!(windows) {
            "WinDivert.dll or WinDivert64.sys missing".to_string()
        } else {
            "nfqws binary missing".to_string()
        },
        severity: if install.windivert_found {
            "ok".to_string()
        } else {
            "error".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "admin_rights".to_string(),
        label: "Elevated privileges".to_string(),
        ok: caps.is_admin,
        detail: if caps.is_admin {
            "Running with elevated privileges".to_string()
        } else {
            "Administrator/root privileges required to start DPI bypass".to_string()
        },
        severity: if caps.is_admin {
            "ok".to_string()
        } else {
            "warn".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "zapret_active".to_string(),
        label: "Zapret runtime".to_string(),
        ok: install.service_active,
        detail: if install.service_active {
            "Zapret is currently running".to_string()
        } else {
            "Zapret is currently stopped".to_string()
        },
        severity: if install.service_active {
            "ok".to_string()
        } else {
            "info".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "config".to_string(),
        label: "Zapret config".to_string(),
        ok: install.config_exists,
        detail: if install.config_exists {
            "Configuration file found".to_string()
        } else {
            "No saved Zapret config file yet".to_string()
        },
        severity: if install.config_exists {
            "ok".to_string()
        } else {
            "info".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "hostlist".to_string(),
        label: "User hostlist".to_string(),
        ok: install.hostlist_exists,
        detail: if install.hostlist_exists {
            "zapret-hosts-user.txt found".to_string()
        } else {
            "zapret-hosts-user.txt not created yet".to_string()
        },
        severity: if install.hostlist_exists {
            "ok".to_string()
        } else {
            "info".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "fake_bins".to_string(),
        label: "Fake packet payloads".to_string(),
        ok: fake_bin_count > 0,
        detail: if fake_bin_count > 0 {
            format!("{fake_bin_count} .bin payload(s) in {}", paths.fake_dir.display())
        } else {
            format!("No .bin payloads found in {}", paths.fake_dir.display())
        },
        severity: if fake_bin_count > 0 {
            "ok".to_string()
        } else {
            "warn".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "singbox".to_string(),
        label: "sing-box VPN engine".to_string(),
        ok: caps.singbox_found,
        detail: if caps.singbox_found {
            "sing-box binary available".to_string()
        } else {
            "sing-box not installed (optional, needed for VPN mode)".to_string()
        },
        severity: if caps.singbox_found {
            "ok".to_string()
        } else {
            "info".to_string()
        },
    });

    let ok = install.installed && install.windivert_found;
    DiagnosticReport { ok, items }
}

fn detect_local_ip_and_ipv6() -> (String, bool) {
    let local_ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|sock| {
            sock.connect("1.1.1.1:80")?;
            sock.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_default();

    let ipv6_available = UdpSocket::bind("[::]:0")
        .and_then(|sock| sock.connect("[2606:4700:4700::1111]:80"))
        .is_ok();

    (local_ip, ipv6_available)
}

#[cfg(windows)]
fn detect_windows_dns_and_interface(local_ip: &str) -> (String, Vec<String>) {
    use std::net::IpAddr;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    let mut dns_servers = Vec::new();
    let mut seen_dns = HashSet::new();
    let mut interface_name = String::new();

    let Ok(ifaces) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
        KEY_READ,
    ) else {
        return (interface_name, dns_servers);
    };

    let mut push_dns_list = |raw: &str| {
        for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let s = ip.to_string();
                if seen_dns.insert(s.clone()) && dns_servers.len() < 8 {
                    dns_servers.push(s);
                }
            }
        }
    };

    for guid in ifaces.enum_keys().flatten() {
        let Ok(sub) = ifaces.open_subkey_with_flags(&guid, KEY_READ) else {
            continue;
        };

        let mut matches_local = false;
        if !local_ip.is_empty() {
            if let Ok(dhcp_ip) = sub.get_value::<String, _>("DhcpIPAddress") {
                if dhcp_ip.trim() == local_ip {
                    matches_local = true;
                }
            }
            if !matches_local {
                if let Ok(ips) = sub.get_value::<Vec<String>, _>("IPAddress") {
                    if ips.iter().any(|ip| ip.trim() == local_ip) {
                        matches_local = true;
                    }
                }
            }
        }

        if matches_local && interface_name.is_empty() {
            let conn_path = format!(
                r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{guid}\Connection"
            );
            interface_name = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(&conn_path, KEY_READ)
                .ok()
                .and_then(|k| k.get_value::<String, _>("Name").ok())
                .unwrap_or_else(|| guid.clone());
        }

        // Prioritize DNS from the active interface, or collect all configured DNS
        if let Ok(ns) = sub.get_value::<String, _>("NameServer") {
            push_dns_list(&ns);
        }
        if let Ok(ns) = sub.get_value::<String, _>("DhcpNameServer") {
            push_dns_list(&ns);
        }
    }

    (interface_name, dns_servers)
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_resolv_conf_nameservers(content: &str) -> Vec<String> {
    use std::net::IpAddr;

    let mut dns_servers = Vec::new();
    let mut seen = HashSet::new();
    for line in content.lines() {
        let no_comment = line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("");
        let mut parts = no_comment.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(addr) = parts.next() {
                let raw = addr.split('%').next().unwrap_or(addr);
                if raw.parse::<IpAddr>().is_ok()
                    && seen.insert(addr.to_string())
                    && dns_servers.len() < 8
                {
                    dns_servers.push(addr.to_string());
                }
            }
        }
    }
    dns_servers
}

#[cfg(not(windows))]
fn detect_unix_dns_and_interface() -> (String, Vec<String>) {
    let mut dns_servers = fs::read_to_string("/etc/resolv.conf")
        .map(|c| parse_resolv_conf_nameservers(&c))
        .unwrap_or_default();

    let only_systemd_stub = !dns_servers.is_empty()
        && dns_servers
            .iter()
            .all(|s| s == "127.0.0.53" || s == "127.0.0.54");
    if dns_servers.is_empty() || only_systemd_stub {
        if let Ok(upstream_content) = fs::read_to_string("/run/systemd/resolve/resolv.conf") {
            let upstream = parse_resolv_conf_nameservers(&upstream_content);
            if !upstream.is_empty() {
                dns_servers = upstream;
            }
        }
    }

    let ip_bin = find_ip_binary();
    let interface = Command::new(ip_bin)
        .args(["route", "get", "1.1.1.1"])
        .stdin(Stdio::null())
        .output()
        .ok()
        .and_then(|out| {
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let mut iter = text.split_whitespace();
            while let Some(tok) = iter.next() {
                if tok == "dev" {
                    return iter.next().map(|s| s.to_string());
                }
            }
            None
        })
        .unwrap_or_default();

    (interface, dns_servers)
}

pub async fn diagnose_network() -> NetworkReport {
    let (local_ip, ipv6_available) = detect_local_ip_and_ipv6();

    #[cfg(windows)]
    let (interface, dns_servers) = detect_windows_dns_and_interface(&local_ip);
    #[cfg(not(windows))]
    let (interface, dns_servers) = detect_unix_dns_and_interface();

    let control = crate::probe::probe_control().await;
    let control_ok = control.ok;
    let control_ms = if control_ok { Some(control.ms) } else { None };
    let dns_hijack_suspected = !control_ok && control.failure_stage == "dns";

    let mut items = Vec::new();
    items.push(DiagnosticItem {
        id: "local_ip".to_string(),
        label: "Local IP / Interface".to_string(),
        ok: !local_ip.is_empty(),
        detail: if local_ip.is_empty() {
            "No active IPv4 default route detected".to_string()
        } else if interface.is_empty() {
            local_ip.clone()
        } else {
            format!("{local_ip} ({interface})")
        },
        severity: if local_ip.is_empty() {
            "error".to_string()
        } else {
            "ok".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "dns_servers".to_string(),
        label: "System DNS resolvers".to_string(),
        ok: !dns_servers.is_empty(),
        detail: if dns_servers.is_empty() {
            "No system DNS servers detected".to_string()
        } else {
            dns_servers.join(", ")
        },
        severity: if dns_servers.is_empty() {
            "warn".to_string()
        } else {
            "ok".to_string()
        },
    });

    items.push(DiagnosticItem {
        id: "ipv6".to_string(),
        label: "IPv6 route".to_string(),
        ok: ipv6_available,
        detail: if ipv6_available {
            "IPv6 outbound route available".to_string()
        } else {
            "IPv6 route unavailable (IPv4 only)".to_string()
        },
        severity: "info".to_string(),
    });

    items.push(DiagnosticItem {
        id: "control_probe".to_string(),
        label: "Control connectivity".to_string(),
        ok: control_ok,
        detail: if control_ok {
            format!("Reachable ({} ms)", control.ms)
        } else if !control.error.is_empty() {
            control.error.clone()
        } else {
            "Control endpoint unreachable".to_string()
        },
        severity: if control_ok {
            "ok".to_string()
        } else {
            "warn".to_string()
        },
    });

    let ok = !local_ip.is_empty() && !dns_servers.is_empty() && control_ok;

    NetworkReport {
        ok,
        interface,
        local_ip,
        dns_servers,
        dns_hijack_suspected,
        ipv6_available,
        control_ok,
        control_ms,
        items,
    }
}

/// Hint the OS memory manager to trim idle working-set pages for the current
/// process (used after destroying the WebView2 UI when hiding to tray).
pub fn trim_working_set() {
    #[cfg(windows)]
    unsafe {
        let proc = windows_sys::Win32::System::Threading::GetCurrentProcess();
        let _ = windows_sys::Win32::System::Threading::SetProcessWorkingSetSize(
            proc,
            usize::MAX,
            usize::MAX,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_paths(root: &Path) -> AppPaths {
        AppPaths {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            state_file: root.join("config").join("state.json"),
            secrets_file: root.join("config").join("secrets.json"),
            custom_strategies_dir: root.join("config").join("strategies"),
            zapret_dir: root.join("data").join("zapret"),
            zapret2_dir: root.join("data").join("zapret2"),
            lua_dir: root.join("data").join("zapret2").join("lua"),
            lists_dir: root.join("data").join("lists"),
            fake_dir: root.join("data").join("fake"),
            backup_dir: root.join("data").join("backups"),
        }
    }

    #[test]
    fn atomic_write_bytes_creates_and_replaces_file() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("nested").join("config.json");

        atomic_write_bytes(&target, b"hello world", false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello world");

        atomic_write_bytes(&target, b"updated secret", true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"updated secret");

        // Ensure no leftover .tmp files remain
        let leftovers: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn combined_windows_filters_keep_native_ports_and_exclude_tun_and_server() {
        let Some(root) = std::env::var_os("ZHUB_TEST_ZAPRET_ROOT").map(PathBuf::from) else { return };
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path());
        paths.ensure_dirs().unwrap();
        let p = crate::vpn::import_profiles_report("vless://11111111-2222-3333-4444-555555555555@192.0.2.9:443?security=tls&sni=example.com#Lab",None).unwrap().0.remove(0);
        let rules = vec![crate::AppRouteRule {process:"firefox.exe".into(),route:"vpn".into()},crate::AppRouteRule {process:"steam.exe".into(),route:"direct".into()}];
        let (_,scope) = crate::combined::prepare(&p, rules, "zapret").await.unwrap();
        for (engine, flag) in [("zapret/winws.exe","--wf-tcp=80,443"),("zapret2/winws2.exe","--wf-tcp-out=80,443")] {
            let bin = root.join(engine);
            let args = scoped_winws_args(&paths,&bin,vec![flag.into(),"--filter-tcp=443".into()],Some(&scope)).unwrap();
            let raw = args.iter().find(|a| a.starts_with("--wf-raw=")).unwrap();
            assert!(raw.contains("192.0.2.9") && raw.contains("172.29.209.1") && raw.contains("443"));
            assert!(args.contains(&"--filter-tcp=443".to_string()));
            assert!(Command::new(bin).arg("--dry-run").args(&args).status().unwrap().success());
        }
    }

    #[test]
    fn detect_zapret_install_reports_missing_and_complete() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();

        let empty_status = detect_zapret_install(&paths);
        assert_eq!(empty_status.engine, "zapret2");
        assert!(!empty_status.installed);
        assert!(!empty_status.v2_installed);
        assert!(!empty_status.v1_installed);
        assert!(!empty_status.lua_ready);
        assert!(!empty_status.missing_files.is_empty());

        #[cfg(windows)]
        {
            for &name in REQUIRED_WINDOWS_FILES {
                fs::write(paths.zapret_dir.join(name), b"stub").unwrap();
            }
            fs::write(paths.zapret_dir.join("zapret_version.txt"), "v72.13\n").unwrap();
            fs::write(paths.zapret_dir.join("config"), "NFQWS_ENABLE=1\n").unwrap();
            fs::write(paths.lists_dir.join("zapret-hosts-user.txt"), "youtube.com\n").unwrap();

            let v1_status = detect_zapret_install_for_engine(&paths, "zapret1");
            assert_eq!(v1_status.engine, "zapret1");
            assert!(v1_status.installed);
            assert!(v1_status.v1_installed);
            assert!(!v1_status.v2_installed);
            assert!(v1_status.missing_files.is_empty());
            assert!(v1_status.windivert_found);
            assert!(v1_status.cygwin_found);
            assert_eq!(v1_status.installed_version.as_deref(), Some("v72.13"));
            assert_eq!(v1_status.v1_version.as_deref(), Some("v72.13"));
            assert!(v1_status.config_exists);
            assert!(v1_status.hostlist_exists);
            assert!(v1_status.binary_path.ends_with("winws.exe"));

            for &name in REQUIRED_WINDOWS_V2_FILES {
                fs::write(paths.zapret2_dir.join(name), b"stub").unwrap();
            }
            for &lua in REQUIRED_LUA_FILES {
                fs::write(paths.lua_dir.join(lua), b"-- lua").unwrap();
            }
            fs::write(paths.zapret2_dir.join("zapret2_version.txt"), "v0.9.4.5\n").unwrap();

            let v2_status = detect_zapret_install(&paths);
            assert_eq!(v2_status.engine, "zapret2");
            assert!(v2_status.installed);
            assert!(v2_status.v2_installed);
            assert!(v2_status.v1_installed);
            assert!(v2_status.lua_ready);
            assert!(v2_status.missing_files.is_empty());
            assert_eq!(v2_status.installed_version.as_deref(), Some("v0.9.4.5"));
            assert_eq!(v2_status.v2_version.as_deref(), Some("v0.9.4.5"));
            assert_eq!(v2_status.v1_version.as_deref(), Some("v72.13"));
            assert!(v2_status.binary_path.ends_with("winws2.exe"));
        }

        #[cfg(not(windows))]
        {
            atomic_write_executable_bytes(&paths.zapret_dir.join("nfqws"), b"stub").unwrap();
            fs::write(paths.zapret_dir.join("zapret_version.txt"), "v72.13\n").unwrap();
            let v1_status = detect_zapret_install_for_engine(&paths, "zapret1");
            assert!(v1_status.installed);
            assert!(v1_status.v1_installed);
            assert_eq!(v1_status.installed_version.as_deref(), Some("v72.13"));

            atomic_write_executable_bytes(&paths.zapret2_dir.join("nfqws2"), b"stub").unwrap();
            for &lua in REQUIRED_LUA_FILES {
                fs::write(paths.lua_dir.join(lua), b"-- lua").unwrap();
            }
            fs::write(paths.zapret2_dir.join("zapret2_version.txt"), "v0.9.4.5\n").unwrap();
            let v2_status = detect_zapret_install(&paths);
            assert!(v2_status.installed);
            assert!(v2_status.v2_installed);
            assert!(v2_status.lua_ready);
            assert_eq!(v2_status.installed_version.as_deref(), Some("v0.9.4.5"));
        }
    }

    #[test]
    fn hostlists_roundtrip_normalizes_and_deduplicates() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();

        let custom = vec![
            "YouTube.com".to_string(),
            "  youtube.com  ".to_string(),
            "# comment".to_string(),
            "".to_string(),
            "discord.com".to_string(),
        ];
        let exclude = vec!["localhost".to_string(), "example.org".to_string()];

        write_hostlists(&paths, &custom, &exclude).unwrap();

        let read_custom = read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user.txt"));
        assert_eq!(read_custom, vec!["youtube.com", "discord.com"]);

        let read_exclude =
            read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user-exclude.txt"));
        assert_eq!(read_exclude, vec!["localhost", "example.org"]);
    }

    #[test]
    fn autostart_desktop_entry_format_and_parse() {
        let normal = format_autostart_desktop_entry("/usr/bin/zhub", false);
        assert!(normal.contains("Exec=/usr/bin/zhub\n"));
        assert!(!normal.contains("--minimized"));
        assert_eq!(parse_autostart_desktop_entry(&normal), (true, false));

        let minimized = format_autostart_desktop_entry("/opt/My Apps/zhub", true);
        assert!(minimized.contains("Exec=\"/opt/My Apps/zhub\" --minimized\n"));
        assert_eq!(parse_autostart_desktop_entry(&minimized), (true, true));

        assert_eq!(parse_autostart_desktop_entry(""), (false, false));
        assert_eq!(parse_autostart_desktop_entry("# Exec=/usr/bin/zhub\n"), (false, false));
    }

    #[test]
    fn winws_error_survives_subsequent_launch() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("winws.log");
        fs::write(&path, b"version\xff\n\x1b[31mfile not found\x1b[0m\n").unwrap();
        assert_eq!(winws_failure_detail(&path), "file not found");
        fs::write(&path, b"success").unwrap();
        let saved = fs::read_to_string(tmp.path().join("winws-last-error.log")).unwrap();
        assert!(saved.ends_with("file not found"));
        assert!(!saved.contains('\x1b'));
    }

    #[test]
    fn winws2_retries_only_the_first_exit_34() {
        assert!(retry_winws2_start(Some(34), false));
        assert!(!retry_winws2_start(Some(34), true));
        assert!(!retry_winws2_start(Some(1), false));
        assert!(!retry_winws2_start(None, false));
    }

    #[test]
    fn strip_ansi_escapes_removes_sgr_sequences() {
        let raw = "\x1b[31mFATAL\x1b[0m[0000] start service: boom";
        assert_eq!(strip_ansi_escapes(raw), "FATAL[0000] start service: boom");
        assert_eq!(strip_ansi_escapes("plain text"), "plain text");
    }

    #[test]
    fn parse_os_release_handles_arch_ubuntu_fedora_and_quotes() {
        let arch = r#"
# Arch Linux
NAME="Arch Linux"
PRETTY_NAME="Arch Linux"
ID=Arch
BUILD_ID=rolling
"#;
        assert_eq!(
            parse_os_release(arch),
            (Some("arch".to_string()), Some("Arch Linux".to_string()))
        );

        let cachy = r#"
ID='CachyOS'
ID_LIKE=arch
PRETTY_NAME="CachyOS \"Rolling\""
"#;
        assert_eq!(
            parse_os_release(cachy),
            (
                Some("cachyos".to_string()),
                Some("CachyOS \"Rolling\"".to_string())
            )
        );

        let ubuntu = r#"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
ID=ubuntu
ID_LIKE=debian
"#;
        assert_eq!(
            parse_os_release(ubuntu),
            (
                Some("ubuntu".to_string()),
                Some("Ubuntu 24.04.1 LTS".to_string())
            )
        );

        assert_eq!(parse_os_release("# only comments\n\n"), (None, None));
    }

    #[test]
    fn parse_desktop_entry_exec_supports_tryexec_quotes_and_env() {
        let with_try_exec = r#"
[Desktop Entry]
Type=Application
Name=Discord
TryExec=/usr/bin/discord
Exec=env ELECTRON_OZONE_PLATFORM_HINT=auto /usr/bin/discord --start-minimized %U
[Desktop Action Quit]
Exec=/usr/bin/other
"#;
        assert_eq!(
            parse_desktop_entry_exec(with_try_exec).as_deref(),
            Some("/usr/bin/discord")
        );

        let quoted_exec = r#"
[Desktop Entry]
Type=Application
Name=My Game
Exec="/opt/My Games/Cool Launcher/launcher" --fullscreen %u
"#;
        assert_eq!(
            parse_desktop_entry_exec(quoted_exec).as_deref(),
            Some("/opt/My Games/Cool Launcher/launcher")
        );

        let env_wrapped = r#"
[Desktop Entry]
Type=Application
Name=Steam
Exec=/usr/bin/env -u LD_PRELOAD STEAM_RUNTIME=1 -- "/usr/lib/steam/steam bin" %U
"#;
        assert_eq!(
            parse_desktop_entry_exec(env_wrapped).as_deref(),
            Some("/usr/lib/steam/steam bin")
        );

        let escaped_spaces = r#"
[Desktop Entry]
Type=Application
Exec=/opt/My\ App/app --flag
"#;
        assert_eq!(
            parse_desktop_entry_exec(escaped_spaces).as_deref(),
            Some("/opt/My App/app")
        );

        let wrong_section_only = r#"
[Desktop Action Open]
Exec=/usr/bin/should-ignore
"#;
        assert_eq!(parse_desktop_entry_exec(wrong_section_only), None);
    }

    #[test]
    fn parse_singbox_version_enforces_1_12_minimum() {
        assert!(!parse_singbox_version_is_supported(
            "sing-box version 1.10.7\nEnvironment: go1.23"
        ));
        assert!(!parse_singbox_version_is_supported(
            "sing-box version 1.11.9\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 1.12.0\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 1.14.10-beta.1\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 2.0.0\n"
        ));
        assert!(!parse_singbox_version_is_supported("not sing-box"));
    }

    #[test]
    fn atomic_write_executable_bytes_and_is_executable_file_work() {
        let dir = TempDir::new().unwrap();
        let bin_path = dir.path().join("bin").join("tool");
        atomic_write_executable_bytes(&bin_path, b"#!/bin/sh\necho ok\n").unwrap();
        assert!(is_executable_file(&bin_path));
        assert!(!is_executable_file(dir.path()));
        assert!(!is_executable_file(&dir.path().join("missing")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[test]
    fn autostart_desktop_entry_escapes_special_chars() {
        let entry = format_autostart_desktop_entry(r#"/opt/$USER/my"app`1\zhub"#, true);
        assert!(entry.contains(r#"Exec="/opt/\$USER/my\"app\`1\\zhub" --minimized"#));
        assert_eq!(parse_autostart_desktop_entry(&entry), (true, true));

        let injected = format_autostart_desktop_entry("/usr/bin/zhub\nExec=evil", false);
        assert!(!injected.contains("\nExec=evil"));
    }

    #[test]
    fn unix_vpn_and_resolv_conf_helpers_parse_correctly() {
        assert!(ovpn_config_has_dev_directive("client\ndev tun\nproto udp\n"));
        assert!(!ovpn_config_has_dev_directive("# dev tun\nclient\nproto udp\n"));

        assert!(awg_config_has_dns_directive("[Interface]\nDNS = 1.1.1.1\n"));
        assert!(!awg_config_has_dns_directive("[Interface]\n# DNS = 1.1.1.1\nAddress = 10.0.0.2/32\n"));

        let resolv = "\
# Generated by systemd-resolved
nameserver 127.0.0.53
nameserver 1.1.1.1 # cloudflare
nameserver 2606:4700:4700::1111
nameserver invalid-ip
";
        assert_eq!(
            parse_resolv_conf_nameservers(resolv),
            vec!["127.0.0.53", "1.1.1.1", "2606:4700:4700::1111"]
        );
    }
}

/// Interface octets as seen by applications (received, transmitted).
/// Never fall back to a physical adapter: that would count unrelated traffic.
pub fn tunnel_octets() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let read = |key: &str| -> Option<u64> {
            std::fs::read_to_string(format!("/sys/class/net/zh-tun/statistics/{key}"))
                .ok()?.trim().parse().ok()
        };
        Some((read("rx_bytes")?, read("tx_bytes")?))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
        };
        let alias: Vec<u16> = "zh-tun".encode_utf16().chain([0]).collect();
        // SAFETY: the UTF-16 alias is NUL terminated. The zeroed POD row is
        // initialized with the LUID before asking Windows to fill its counters.
        unsafe {
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) != 0
                || GetIfEntry2(&mut row) != 0
            {
                return None;
            }
            Some((row.InOctets, row.OutOctets))
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    None
}
