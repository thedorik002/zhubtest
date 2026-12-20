//! Lossless Windows profiles. Only compiled-in argument lists are executable;
//! the ordinary config editor and imported strategies retain their validated compiler.
use crate::{game_fixes, platform, zapret_config, GameSettings, ZapretConfig, ZhubError, ZhubResult};
use include_dir::{include_dir, Dir};
use std::path::Path;

pub(crate) static PRESETS: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../assets/flowseal-v1/presets");
static BINS: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../assets/flowseal-v1/bin");
static LISTS: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../assets/flowseal-v1/lists");
const VERSION: &str = "flowseal-1.10.4";

pub(crate) fn preset(name: &str) -> Option<&'static str> {
    PRESETS.get_file(format!("{name}.args"))?.contents_utf8()
}

// The editor stores one list per rule. Use this projection for display and
// change detection only, never to reconstruct the original command line.
pub(crate) fn projection(template: &str) -> ZhubResult<ZapretConfig> {
    let mut args = template.lines();
    let tcp = args.next().and_then(|s| s.strip_prefix("--wf-tcp=")).unwrap_or_default();
    let udp = args.next().and_then(|s| s.strip_prefix("--wf-udp=")).unwrap_or_default();
    let body = args.filter(|s| !matches!(*s, "--hostlist=%LISTS%list-general-user.txt" | "--hostlist-exclude=%LISTS%list-exclude-user.txt"))
        .collect::<Vec<_>>().join("\n");
    let raw = format!("NFQWS_PORTS_TCP={tcp}\nNFQWS_PORTS_UDP={udp}\nNFQWS_OPT='\n{body}\n'")
        .replace("%GameFilterTCP%", "1024-65535").replace("%GameFilterUDP%", "1024-65535")
        .replace("%LISTS%", "").replace("%BIN%", "");
    let (config, _) = zapret_config::parse_config(&raw)?;
    zapret_config::validate_config(&config)?;
    Ok(config)
}

fn write_assets(dir: &Path, files: &Dir<'_>) -> ZhubResult<()> {
    let root = dir.join(VERSION);
    std::fs::create_dir_all(&root)?;
    let meta = std::fs::symlink_metadata(&root)?;
    if !meta.is_dir() || meta.is_symlink() {
        return Err(ZhubError::Security("invalid classic asset directory".into()));
    }
    for file in files.files() {
        let path = root.join(file.path());
        match std::fs::symlink_metadata(&path) {
            Ok(m) if !m.is_file() => return Err(ZhubError::Security("invalid classic asset".into())),
            Ok(m) if m.len() == file.contents().len() as u64 && std::fs::read(&path)? == file.contents() => continue,
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => platform::atomic_write_bytes(&path, file.contents(), false)?,
        }
    }
    Ok(())
}

pub fn prepare_assets(paths: &platform::AppPaths) -> ZhubResult<()> {
    write_assets(&paths.fake_dir, &BINS)?;
    write_assets(&paths.lists_dir, &LISTS)
}

pub(crate) fn arguments(template: &str, paths: &platform::AppPaths, settings: &GameSettings) -> Vec<String> {
    let (tcp, udp, _) = game_fixes::resolve_game_filter_ports(settings);
    template.lines().map(|arg| {
        if let Some((flag, value)) = arg.split_once('=') {
            let path = if let Some(name) = value.strip_prefix("%BIN%") {
                // Game settings can explicitly select replacements for these two files.
                let selected = match name {
                    "ACTIVE_GAME_UDP.bin" => settings.active_game_udp_fake.as_str(),
                    "ACTIVE_DISCORD_UDP.bin" => settings.active_discord_udp_fake.as_str(),
                    _ => name,
                };
                Some(if selected != name {
                    paths.fake_dir.join(name)
                } else {
                    paths.fake_dir.join(VERSION).join(name)
                })
            } else if let Some(name) = value.strip_prefix("%LISTS%") {
                let lists = &paths.lists_dir;
                Some(match name {
                    "list-general-user.txt" => lists.join("zapret-hosts-user.txt"),
                    "list-exclude-user.txt" => lists.join("zapret-hosts-user-exclude.txt"),
                    "ipset-all.txt" | "ipset-exclude-user.txt" => lists.join(name),
                    _ => lists.join(VERSION).join(name),
                })
            } else { None };
            if let Some(path) = path {
                return format!("{flag}={}", path.display());
            }
        }
        arg.replace("%GameFilterTCP%", &tcp).replace("%GameFilterUDP%", &udp)
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_profiles_round_trip_and_have_local_assets() {
        let mut count = 0;
        for file in PRESETS.files() {
            let text = file.contents_utf8().unwrap();
            let cfg = projection(text).unwrap_or_else(|err| panic!("{:?}: {err}", file.path()));
            let saved = zapret_config::render_linux_config(&cfg, "/opt/zapret").unwrap();
            assert_eq!(cfg, zapret_config::parse_config(&saved).unwrap().0);
            for arg in text.lines() {
                assert!(arg.starts_with("--"));
                if let Some((_, name)) = arg.split_once("%BIN%") {
                    assert!(BINS.get_file(name).is_some(), "missing {name}");
                }
                if let Some((_, name)) = arg.split_once("%LISTS%") {
                    assert!(LISTS.get_file(name).is_some() || matches!(name,
                        "list-general-user.txt" | "list-exclude-user.txt" | "ipset-exclude-user.txt" | "ipset-all.txt"));
                }
            }
            count += 1;
        }
        assert_eq!(count, 22);
    }

    #[test]
    fn alt11_retains_all_profiles_and_user_lists() {
        let template = preset("general_ALT11").unwrap();
        assert_eq!(template.lines().filter(|arg| *arg == "--new").count(), 8);
        assert!(template.contains("%BIN%tls_clienthello_www_sferum_ru.bin"));
        assert!(template.contains("--ipset-exclude=%LISTS%ipset-exclude-user.txt"));
        assert!(template.contains("--hostlist=%LISTS%list-general-user.txt"));
    }
}

#[cfg(test)]
#[test]
fn repairs_versioned_assets_without_touching_shared_files() {
    let tmp = tempfile::tempdir().unwrap();
    let shared = tmp.path().join("list-google.txt");
    std::fs::write(&shared, b"custom").unwrap();
    write_assets(tmp.path(), &LISTS).unwrap();
    let versioned = tmp.path().join(VERSION).join("list-google.txt");
    let original = std::fs::read(&versioned).unwrap();
    std::fs::write(&versioned, vec![0; original.len()]).unwrap();
    write_assets(tmp.path(), &LISTS).unwrap();
    assert_eq!(std::fs::read(versioned).unwrap(), original);
    assert_eq!(std::fs::read(shared).unwrap(), b"custom");
}
