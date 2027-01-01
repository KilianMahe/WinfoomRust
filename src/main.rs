// Main entry point - launches the graphical interface
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod bypass;
mod config;
mod proxy;
mod relay;
#[cfg(windows)]
mod secret;
#[cfg(windows)]
mod startup;
mod gui;
mod auth;
mod pac;
mod tray;
mod wsl;
#[cfg(test)]
mod proxy_tests;

use eframe::egui;
use tracing_subscriber::fmt::writer::MakeWriterExt;
use std::path::{Path, PathBuf};

const LOG_DIR_NAME: &str = "WinfoomRust";
const LOG_FILE_PREFIX: &str = "winfoom.log";
const MAX_LOG_FILES: usize = 14;

fn cleanup_old_logs(log_dir: &Path) {
    let entries = match std::fs::read_dir(log_dir) {
        Ok(entries) => entries,
        Err(e) => {
            tracing::warn!("Unable to read logs folder {:?}: {}", log_dir, e);
            return;
        }
    };

    let mut log_files: Vec<(std::path::PathBuf, std::time::SystemTime)> = entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let path = entry.path();
            let name = path.file_name()?.to_str()?;

            if !name.starts_with(LOG_FILE_PREFIX) {
                return None;
            }

            let modified = entry
                .metadata()
                .ok()
                .and_then(|meta| meta.modified().ok())
                .unwrap_or(std::time::SystemTime::UNIX_EPOCH);

            Some((path, modified))
        })
        .collect();

    log_files.sort_by(|a, b| b.1.cmp(&a.1));

    for (old_path, _) in log_files.into_iter().skip(MAX_LOG_FILES) {
        if let Err(e) = std::fs::remove_file(&old_path) {
            tracing::warn!("Unable to delete old log {:?}: {}", old_path, e);
        }
    }
}

fn prepare_log_dir() -> PathBuf {
    let app_data = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    let winfoom_dir = app_data.join(LOG_DIR_NAME);
    let _ = std::fs::create_dir_all(&winfoom_dir);
    winfoom_dir
}

fn init_tracing(log_dir: &Path, log_level: &str) -> tracing_appender::non_blocking::WorkerGuard {
    // Use tracing_appender with daily rotation
    let file_appender = tracing_appender::rolling::daily(log_dir, LOG_FILE_PREFIX);
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .or_else(|_| tracing_subscriber::EnvFilter::try_new(log_level))
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    
    #[cfg(debug_assertions)]
    let log_writer = std::io::stdout.and(non_blocking);

    #[cfg(not(debug_assertions))]
    let log_writer = non_blocking;

    tracing_subscriber::fmt()
        .with_writer(log_writer)
        .with_env_filter(env_filter)
        .init();

    guard
}

fn main() -> anyhow::Result<()> {
    #[cfg(windows)]
    if !startup::is_first_instance() {
        return Ok(());
    }

    // Load configuration
    let (config, config_error) = match config::Config::load() {
        Ok(mut config) => {
            let warning = config.load_warning.take();
            (config, warning)
        }
        Err(e) => (config::Config::default(), Some(e.to_string())),
    };

    // Prepare logs directory
    let log_dir = prepare_log_dir();
    cleanup_old_logs(&log_dir);
    let _log_guard = init_tracing(&log_dir, &config.log_level);

    tracing::info!("Starting WinfoomRust");
    if let Some(error) = &config_error {
        tracing::error!("{}", error);
    }
    tracing::info!("Logs directory: {:?}", log_dir);
    tracing::info!("Log retention: {} files max", MAX_LOG_FILES);

    let window_icon =
        eframe::icon_data::from_png_bytes(include_bytes!("../assets/window-icon.png")).ok();

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([760.0, 720.0])
        .with_min_inner_size([560.0, 420.0])
        .with_clamp_size_to_monitor_size(true)
        .with_resizable(true)
        .with_title("WinfoomRust - Proxy Facade");

    if let Some(icon) = window_icon {
        viewport = viewport.with_icon(icon);
    }
    
    // Graphical interface options
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let runtime = tokio::runtime::Runtime::new()?;
    let handle = runtime.handle().clone();

    // Launch the application
    let result = eframe::run_native(
        "WinfoomRust",
        options,
        Box::new(|cc| Ok(Box::new(gui::WinfoomrustApp::new(config, config_error, &cc.egui_ctx, handle)))),
    );
    // Do not wait for a PAC download that is still running
    runtime.shutdown_background();
    result.map_err(|e| anyhow::anyhow!("eframe error: {:?}", e))
}
