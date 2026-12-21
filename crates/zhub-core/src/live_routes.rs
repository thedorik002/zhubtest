//! sing-box watches local source rule sets. Each session owns a separate
//! directory so that preparing a replacement cannot modify the active tunnel.
use crate::{combined, platform, AppRouteRule, ZhubError, ZhubResult};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

pub(crate) struct LiveRoutes {
    dir: TempDir,
    mode: String,
}

struct Set {
    tag: String,
    outbound: &'static str,
    bytes: Vec<u8>,
}

fn sets(mode: &str, fallback: &str, rules: &[AppRouteRule]) -> ZhubResult<Vec<Set>> {
    let (default, rules) = combined::effective(mode, fallback, rules);
    let mut result = Vec::new();
    // Full paths before basenames, then the default for new TCP/UDP flows.
    for tier in ["path", "name", "default"] {
        for target in ["vpn", "zapret", "direct"] {
            let outbound = match (mode, target) {
                ("vpn", "zapret") | ("zapret", "vpn") => continue,
                (_, "vpn") => "vpn",
                ("vpn", _) | (_, "zapret") => "direct",
                _ => "bypass",
            };
            let mut entries = Vec::new();
            if tier == "default" {
                if default == target {
                    entries.push(json!({"network": ["tcp", "udp"]}));
                }
            } else {
                for rule in &rules {
                    if rule.route == target && rule.process.contains(['/', '\\']) == (tier == "path") {
                        let (key, value) = combined::process_match(rule.process.clone());
                        entries.push(json!({(key): [value]}));
                    }
                }
            }
            result.push(Set {
                tag: format!("apps-{tier}-{target}"),
                outbound,
                bytes: serde_json::to_vec(&json!({"version": 3, "rules": entries}))?,
            });
        }
    }
    Ok(result)
}

impl LiveRoutes {
    pub(crate) fn prepare(
        paths: &platform::AppPaths, mode: &str, default: &str, rules: &[AppRouteRule],
        cfg: &mut Value,
    ) -> ZhubResult<Self> {
        let dir = tempfile::Builder::new().prefix("routes-").tempdir_in(&paths.config_dir)?;
        let mut sources = Vec::new();
        for set in sets(mode, default, rules)? {
            let path = dir.path().join(&set.tag);
            platform::atomic_write_bytes(&path, &set.bytes, true)?;
            sources.push(json!({"type":"local", "tag":set.tag, "format":"source", "path":path}));
            cfg["route"]["rules"].as_array_mut().expect("route template").push(json!({
                "rule_set":[set.tag], "action":"route", "outbound":set.outbound
            }));
        }
        cfg["route"]["rule_set"] = Value::Array(sources);
        cfg["route"]["find_process"] = json!(true);
        #[cfg(not(test))]
        platform::check_singbox(paths, &serde_json::to_vec(cfg)?)?;
        Ok(Self { dir, mode: mode.into() })
    }

    pub(crate) fn stage(
        &self, paths: &platform::AppPaths, config: &[u8], default: &str, rules: &[AppRouteRule],
    ) -> ZhubResult<Update> {
        let mut cfg: Value = serde_json::from_slice(config)?;
        let staged = tempfile::Builder::new().prefix("check-").tempdir_in(&paths.config_dir)?;
        let mut changes = Vec::new();
        for (i, set) in sets(&self.mode, default, rules)?.into_iter().enumerate() {
            let path = self.dir.path().join(&set.tag);
            let old = std::fs::read(&path)?;
            if old == set.bytes { continue; }
            let candidate = staged.path().join(&set.tag);
            platform::atomic_write_bytes(&candidate, &set.bytes, true)?;
            cfg["route"]["rule_set"][i]["path"] = json!(candidate);
            changes.push((path, old, set.bytes));
        }
        #[cfg(not(test))]
        if !changes.is_empty() {
            platform::check_singbox(paths, &serde_json::to_vec(&cfg)?)?;
        }
        Ok(Update(changes))
    }
}

pub(crate) struct Update(Vec<(PathBuf, Vec<u8>, Vec<u8>)>);

// Never unlink a watched file on Windows if the replacement fails.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> ZhubResult<()> {
    use std::io::Write;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}

impl Update {
    pub(crate) fn commit(self, save: impl FnOnce() -> ZhubResult<()>) -> ZhubResult<()> {
        let mut written = 0;
        let result = self.0.iter().try_for_each(|(path, _, bytes)| {
            replace(path, bytes)?;
            written += 1;
            Ok(())
        }).and_then(|()| save());
        if let Err(error) = result {
            let mut failed = false;
            for (path, old, _) in self.0[..written].iter().rev() {
                failed |= replace(path, old).is_err();
            }
            if failed {
                return Err(ZhubError::Config(format!("{error}; route rollback failed, reconnect required")));
            }
            return Err(error);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_follow_enabled_outputs_and_path_priority() {
        let rules = [
            AppRouteRule { process: "chat.exe".into(), route: "vpn".into() },
            AppRouteRule { process: "C:/Apps/chat.exe".into(), route: "direct".into() },
            AppRouteRule { process: "browser.exe".into(), route: "zapret".into() },
        ];
        for mode in ["vpn", "zapret", "combined"] {
            let active: Vec<_> = sets(mode, "direct", &rules).unwrap().into_iter()
                .filter(|s| {
                    let doc: Value = serde_json::from_slice(&s.bytes).unwrap();
                    !doc["rules"].as_array().unwrap().is_empty()
                })
                .collect();
            let direct = if mode == "vpn" { "direct" } else { "bypass" };
            assert_eq!(active[0].tag, "apps-path-direct");
            assert_eq!(active[0].outbound, direct);
            assert_eq!(active.last().unwrap().tag, "apps-default-direct");
            let outputs: Vec<_> = active.iter().map(|s| s.outbound).collect();
            match mode {
                "vpn" => assert_eq!(outputs, ["direct", "vpn", "direct"]),
                "zapret" => assert_eq!(outputs, ["bypass", "direct", "bypass"]),
                _ => assert_eq!(outputs, ["bypass", "vpn", "direct", "bypass"]),
            }
        }
    }

    #[test]
    fn restores_all_changed_files_when_settings_fail() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        let changes = Update(vec![
            (a.clone(), vec![1], vec![2]),
            (b.clone(), vec![3], vec![4]),
        ]);
        for (path, old, _) in &changes.0 { std::fs::write(path, old).unwrap(); }
        assert!(changes.commit(|| {
            assert_eq!(std::fs::read(&a)?, vec![2]);
            assert_eq!(std::fs::read(&b)?, vec![4]);
            Err(ZhubError::Config("simulated save failure".into()))
        }).is_err());
        assert_eq!(std::fs::read(a).unwrap(), vec![1]);
        assert_eq!(std::fs::read(b).unwrap(), vec![3]);
    }
}
