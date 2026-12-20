use zhub_core::{catalog, game_fixes, platform::AppPaths, zapret_config, GameSettings};
use std::{path::PathBuf, process::Command};

fn main() {
    let exe = PathBuf::from(std::env::args_os().nth(1).unwrap()).canonicalize().unwrap();
    let paths = AppPaths::discover();
    paths.ensure_dirs().unwrap();
    catalog::ensure_fake_bins_extracted(&paths.fake_dir).unwrap();
    zhub_core::classic::prepare_assets(&paths).unwrap();
    let mut failures = 0;
    for ports in ["disabled", "tcp", "udp", "all"] {
    for mode in ["none", "loaded", "any"] {
        let mut settings = GameSettings::default();
        settings.ipset_mode = mode.to_owned();
        settings.game_filter_mode = ports.to_owned();
        game_fixes::apply_game_settings_to_disk(&paths, &settings, &[], &[]).unwrap();
        let mut total = 0;
        let mut native = 0;
        for item in catalog::list_strategies(None).into_iter().filter(|s| s.engine == "zapret1") {
            let text = catalog::read_strategy_text(&item.id, None).unwrap();
            let prepared = catalog::prepare_strategy_text(&text, "");
            let (cfg, _) = zapret_config::parse_config(&prepared).unwrap();
            let args = if let Some(args) = catalog::classic_args(&item.id, &cfg, &paths, &settings).unwrap() {
                native += 1;
                assert!(args.iter().all(|arg| !arg.contains("%GameFilter") && !arg.contains("%BIN%") && !arg.contains("%LISTS%")));
                let mut edited = cfg.clone();
                edited.rules[0].enabled = false;
                assert!(catalog::classic_args(&item.id, &edited, &paths, &settings).unwrap().is_none());
                args
            } else {
                zapret_config::compile_winws_args(&cfg, &paths.zapret_dir, &paths.lists_dir, &paths.fake_dir).unwrap()
            };
            let out = Command::new(&exe).current_dir(exe.parent().unwrap()).arg("--dry-run").args(&args).output().unwrap();
            let detail = format!("{} {}",String::from_utf8_lossy(&out.stdout),String::from_utf8_lossy(&out.stderr));
            println!("{}: {args:?} {} {detail}",item.name,out.status);
            if !out.status.success() {
                failures += 1;
                let message = detail.split_whitespace().collect::<Vec<_>>().join(" ");
                println!("::warning::{} {mode}: {}",item.name,message.chars().rev().take(360).collect::<String>().chars().rev().collect::<String>());
            }
            total += 1;
        }
        assert_eq!(total,24);
        assert_eq!(native,22);
        println!("::notice::{ports} {mode} checked {total}, cumulative errors {failures}");
    }
    }
    assert_eq!(failures,0);
}
