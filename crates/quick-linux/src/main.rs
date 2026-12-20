//! aws-quick-linux — unofficial lightweight Linux recreation of the
//! AWS Quick desktop shell. See ../../ANALYSIS.md.
//!
//! Default (headless) build: CLI utilities around quick-core.
//! `--features gui`: GTK4 + WebKitGTK window reusing the extracted
//! official renderer with the original preload on a JS shim.

use quick_core::config::Config;
use quick_core::helper;
use quick_core::{auth, token};
use std::process::ExitCode;
use std::time::Duration;

#[cfg(feature = "gui")]
mod gui;

fn main() -> ExitCode {
    // glibc keeps one malloc arena per thread by default; on a 4 GB laptop
    // the WebKit and Wine helper children inherit this and stay much smaller
    // with two arenas. Respect an explicit user setting.
    if std::env::var_os("MALLOC_ARENA_MAX").is_none() {
        std::env::set_var("MALLOC_ARENA_MAX", "2");
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cfg = Config::from_env();
    match args.first().map(|s| s.as_str()) {
        Some("auth-url") => {
            println!("{}", auth::auth_url(auth::stage_is_beta_from_env()));
            ExitCode::SUCCESS
        }
        Some("check") => cmd_check(&cfg, &args),
        Some("--version") | Some("-V") | Some("version") => {
            println!("aws-quick-linux {} (unofficial, clean-room Rust shell)", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        #[cfg(feature = "gui")]
        Some("launch") | None => gui::launch(cfg),
        #[cfg(not(feature = "gui"))]
        Some("launch") | None => {
            eprintln!("This build has no GUI. Rebuild on x86_64 Linux with `--features gui` (see scripts/build.sh).");
            eprintln!("Renderer expected at: {}", cfg.renderer_index().display());
            eprintln!("Run `aws-quick-linux check` to verify extraction + helper.");
            ExitCode::from(2)
        }
        Some(other) => {
            eprintln!("unknown command {other:?}\nusage: aws-quick-linux [launch|check|auth-url|--version]");
            ExitCode::from(2)
        }
    }
}

fn cmd_check(cfg: &Config, args: &[String]) -> ExitCode {
    println!("data_dir   : {}", cfg.data_dir.display());
    println!("base_dir   : {} (~/.quickwork equivalent)", cfg.base_dir.display());
    println!("outpost    : {} (port {})", cfg.outpost_url(), cfg.outpost_port);
    println!("renderer   : {} [{}]", cfg.renderer_index().display(), if cfg.renderer_index().exists() { "found" } else { "MISSING — run scripts/extract-installer.sh" });
    println!("preload.js : {} [{}]", cfg.preload_js().display(), if cfg.preload_js().exists() { "found" } else { "MISSING" });
    println!("auth URL   : {}", auth::auth_url(auth::stage_is_beta_from_env()));

    if args.iter().any(|a| a == "--no-helper") {
        return ExitCode::SUCCESS;
    }
    let Some(cmd) = helper::resolve_helper_command(cfg) else {
        eprintln!("helper     : MISSING (no native quickwork-agent, no AWS_QUICK_HELPER_CMD, no {})", cfg.agent_exe().display());
        eprintln!("             Run scripts/extract-installer.sh, or set AWS_QUICK_HELPER_CMD.");
        return ExitCode::from(3);
    };
    println!("helper     : {} {}", cmd.program, cmd.args.join(" "));
    let tok = match token::generate_instance_token() {
        Ok(t) => t,
        Err(e) => { eprintln!("token: {e}"); return ExitCode::FAILURE; }
    };
    let mut h = match helper::Helper::spawn(&cmd, cfg, &tok) {
        Ok(h) => h,
        Err(e) => { eprintln!("spawn failed: {e}"); return ExitCode::FAILURE; }
    };
    match h.wait_for_port(Duration::from_secs(60)) {
        Ok(lines) => for l in lines { println!("helper: {l}"); },
        Err(e) => { eprintln!("helper port announcement: {e}"); h.stop(); return ExitCode::FAILURE; }
    }
    if h.wait_healthy(cfg, &tok, Duration::from_secs(30)) {
        println!("health     : OK (GET /health on {})", cfg.outpost_url());
        // Exercises the exact call the renderer makes via get-sncs-jwt.
        match quick_core::sncs::fetch(&cfg.outpost_url(), &tok) {
            Ok(_) => println!("sncs       : session minted (signed-in state lives in the helper)"),
            Err(e) => println!("sncs       : {:?} (expected before interactive sign-in)", e.to_json_value()),
        }
        h.stop();
        ExitCode::SUCCESS
    } else {
        eprintln!("health     : FAILED within 30s");
        h.stop();
        ExitCode::FAILURE
    }
}
