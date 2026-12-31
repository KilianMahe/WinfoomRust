// Graphical interface with egui
use crate::config::{Config, ProxyType, HttpAuthProtocol};
use crate::bypass;
use crate::pac::{PacResolver, PAC_RETRY_INTERVAL};
use crate::proxy::{ProxyServer, WslListener, WslStatus};
#[cfg(windows)]
use crate::startup;
use crate::tray::{TrayController, TrayEvent};
use crate::wsl::{self, WslNetwork};
use eframe::egui;
use std::path::PathBuf;
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::Mutex as TokioMutex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProxyRunState {
    Stopped,
    Starting,
    Running,
    Stopping,
}

enum ProxyLifecycleEvent {
    Started(Arc<WslListener>, Option<Arc<PacResolver>>),
    StartFailed(String),
    Stopped,
}

pub struct WinfoomrustApp {
    config: Config,
    proxy_server: Arc<TokioMutex<Option<ProxyServer>>>,
    run_state: ProxyRunState,
    status_message: String,
    error_message: Arc<Mutex<String>>,
    show_password: bool,
    #[cfg(windows)]
    start_with_windows: bool,
    runtime: tokio::runtime::Runtime,
    initialized: bool,
    test_result: Arc<Mutex<Option<Result<String, String>>>>,
    proxy_lifecycle_tx: Sender<ProxyLifecycleEvent>,
    proxy_lifecycle_rx: Receiver<ProxyLifecycleEvent>,
    _tray_controller: Option<TrayController>,
    tray_events: Option<Receiver<TrayEvent>>,
    tray_initialized: bool,
    allow_exit: bool,
    show_configuration_window: bool,
    show_about_window: bool,
    egui_ctx: egui::Context,
    test_state: TestState,
    wsl_listener: Option<Arc<WslListener>>,
    pac_resolver: Option<Arc<PacResolver>>,
    wsl_network: WslNetwork,
    wsl_checked_at: Instant,
}

enum TestState {
    Idle,
    Running,
    Done(Result<String, String>),
}

struct PacSelectionInfo {
    query_url: String,
    selected_proxy: String,
    raw_entries: Vec<String>,
}

impl WinfoomrustApp {
    pub fn new(config: Config, config_error: Option<String>, ctx: &egui::Context) -> Self {
        ctx.all_styles_mut(|style| {
            style.spacing.item_spacing = egui::vec2(8.0, 8.0);
            style.spacing.button_padding = egui::vec2(10.0, 5.0);
            style.spacing.interact_size.y = 26.0;
        });

        let (proxy_lifecycle_tx, proxy_lifecycle_rx) = mpsc::channel();
        Self {
            config,
            proxy_server: Arc::new(TokioMutex::new(None)),
            run_state: ProxyRunState::Stopped,
            status_message: "Proxy stopped".to_string(),
            error_message: Arc::new(Mutex::new(config_error.unwrap_or_default())),
            show_password: false,
            #[cfg(windows)]
            start_with_windows: startup::starts_with_windows(),
            runtime: tokio::runtime::Runtime::new().unwrap(),
            initialized: false,
            test_result: Arc::new(Mutex::new(None)),
            proxy_lifecycle_tx,
            proxy_lifecycle_rx,
            _tray_controller: None,
            tray_events: None,
            tray_initialized: false,
            allow_exit: false,
            show_configuration_window: false,
            show_about_window: false,
            egui_ctx: ctx.clone(),
            test_state: TestState::Idle,
            wsl_listener: None,
            pac_resolver: None,
            wsl_network: wsl::detect(),
            wsl_checked_at: Instant::now(),
        }
    }

    fn start_proxy(&mut self) {
        if self.run_state != ProxyRunState::Stopped {
            return;
        }

        let config = self.config.clone();
        let proxy_server = Arc::clone(&self.proxy_server);
        let error_msg = Arc::clone(&self.error_message);
        let lifecycle_tx = self.proxy_lifecycle_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.run_state = ProxyRunState::Starting;
        self.status_message = format!("Starting proxy on port {}...", self.config.local_port);
        
        self.runtime.spawn(async move {
            let mut server = ProxyServer::new(config.clone());
            
            match server.start().await {
                Ok(_) => {
                    tracing::info!("Proxy server started");
                    // Save configuration
                    if let Err(e) = config.save() {
                        tracing::warn!("Configuration save error: {}", e);
                    } else {
                        tracing::info!("Configuration saved");
                    }
                    // Clear previous errors
                    let mut err = error_msg.lock().unwrap();
                    err.clear();
                }
                Err(e) => {
                    let error_str = format!("Proxy start error: {}", e);
                    tracing::error!("{}", error_str);
                    // Store error for display in the interface
                    let mut err = error_msg.lock().unwrap();
                    *err = error_str;
                    let _ = lifecycle_tx
                        .send(ProxyLifecycleEvent::StartFailed("Proxy failed to start".to_string()));
                    ctx.request_repaint();
                    return; // Don't mark as running if it fails
                }
            }
            
            let started =
                ProxyLifecycleEvent::Started(server.wsl_listener(), server.pac_resolver());
            let mut proxy_guard = proxy_server.lock().await;
            *proxy_guard = Some(server);
            let _ = lifecycle_tx.send(started);
            ctx.request_repaint();
        });
    }

    fn stop_proxy(&mut self) {
        if self.run_state != ProxyRunState::Running {
            return;
        }

        let proxy_server = Arc::clone(&self.proxy_server);
        let lifecycle_tx = self.proxy_lifecycle_tx.clone();
        let ctx = self.egui_ctx.clone();

        self.run_state = ProxyRunState::Stopping;
        self.status_message = "Stopping proxy...".to_string();

        self.runtime.spawn(async move {
            let mut proxy_guard = proxy_server.lock().await;
            if let Some(ref mut server) = *proxy_guard {
                let _ = server.stop().await;
            }
            *proxy_guard = None;
            let _ = lifecycle_tx.send(ProxyLifecycleEvent::Stopped);
            ctx.request_repaint();
        });
    }

    fn shutdown_proxy_blocking(&mut self) {
        if self.run_state == ProxyRunState::Stopped {
            return;
        }

        let proxy_server = Arc::clone(&self.proxy_server);
        self.runtime.block_on(async move {
            let mut proxy_guard = proxy_server.lock().await;
            if let Some(ref mut server) = *proxy_guard {
                let _ = server.stop().await;
            }
            *proxy_guard = None;
        });

        self.run_state = ProxyRunState::Stopped;
        self.status_message = "Proxy stopped".to_string();
    }

    fn request_exit(&mut self, ctx: &egui::Context) {
        self.allow_exit = true;
        self.shutdown_proxy_blocking();
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn controls_locked(&self) -> bool {
        self.run_state != ProxyRunState::Stopped
    }

    fn sync_proxy_status_from_events(&mut self) {
        while let Ok(event) = self.proxy_lifecycle_rx.try_recv() {
            match event {
                ProxyLifecycleEvent::Started(wsl_listener, pac_resolver) => {
                    self.run_state = ProxyRunState::Running;
                    self.wsl_listener = Some(wsl_listener);
                    self.pac_resolver = pac_resolver;
                    self.test_state = TestState::Idle;
                    self.status_message =
                        format!("Proxy started on port {}", self.config.local_port);
                }
                ProxyLifecycleEvent::StartFailed(message) => {
                    self.run_state = ProxyRunState::Stopped;
                    self.wsl_listener = None;
                    self.pac_resolver = None;
                    self.test_state = TestState::Idle;
                    self.status_message = message;
                }
                ProxyLifecycleEvent::Stopped => {
                    self.run_state = ProxyRunState::Stopped;
                    self.wsl_listener = None;
                    self.pac_resolver = None;
                    self.test_state = TestState::Idle;
                    self.status_message = "Proxy stopped".to_string();
                }
            }
        }
    }

    async fn test_connection(url: &str, local_port: u16) -> Result<String, String> {
        if url.is_empty() {
            return Err("Test URL is empty".to_string());
        }

        // Create an HTTP client that uses the local proxy
        let proxy_url = format!("http://127.0.0.1:{}", local_port);
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(&proxy_url).map_err(|e| format!("Proxy error: {}", e))?)
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .map_err(|e| format!("Client creation error: {}", e))?;

        match client.get(url).send().await {
            Ok(response) => {
                let status = response.status();
                Ok(format!(
                    "Status: {}",
                    status.as_u16(),
                ))
            }
            Err(e) => {
                Err(format!("Request error: {}", e))
            }
        }
    }

    async fn pac_selected_proxy_for_url(
        url: &str,
        resolver: &Arc<PacResolver>,
    ) -> Result<PacSelectionInfo, String> {
        let entries = resolver
            .resolve(url)
            .await
            .map_err(|e| format!("PAC resolution error: {}", e))?;

        let raw_entries = entries.clone();

        for entry in entries {
            if let Some(proxy_url) = Self::map_pac_entry_to_proxy_url(&entry) {
                return Ok(PacSelectionInfo {
                    query_url: url.to_string(),
                    selected_proxy: proxy_url,
                    raw_entries,
                });
            }

            let trimmed = entry.trim();
            if trimmed.eq_ignore_ascii_case("DIRECT") || trimmed.eq_ignore_ascii_case("direct://") {
                return Ok(PacSelectionInfo {
                    query_url: url.to_string(),
                    selected_proxy: "DIRECT".to_string(),
                    raw_entries,
                });
            }
        }

        Ok(PacSelectionInfo {
            query_url: url.to_string(),
            selected_proxy: "DIRECT".to_string(),
            raw_entries,
        })
    }

    fn map_pac_entry_to_proxy_url(entry: &str) -> Option<String> {
        let trimmed = entry.trim();
        if trimmed.eq_ignore_ascii_case("DIRECT") || trimmed.eq_ignore_ascii_case("direct://") {
            return None;
        }

        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("http://")
            || lower.starts_with("https://")
            || lower.starts_with("socks://")
            || lower.starts_with("socks4://")
            || lower.starts_with("socks5://")
            || lower.starts_with("socks5h://")
        {
            return Some(trimmed.to_string());
        }

        let mut parts = trimmed.split_whitespace();
        let kind = parts.next()?.to_ascii_uppercase();
        let endpoint = parts.next()?;

        if parts.next().is_some() {
            return None;
        }

        let scheme = match kind.as_str() {
            "PROXY" | "HTTP" => "http",
            "SOCKS" => "socks5h",
            "SOCKS4" => "socks4",
            "SOCKS5" => "socks5h",
            _ => return None,
        };

        Some(format!("{}://{}", scheme, endpoint))
    }

    fn format_pac_raw_entries(entries: &[String]) -> String {
        if entries.is_empty() {
            "[]".to_string()
        } else {
            format!("[{}]", entries.join(", "))
        }
    }

    fn logs_directory() -> PathBuf {
        let app_data = dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."));
        app_data.join("WinfoomRust")
    }

    fn open_logs_directory() -> Result<(), String> {
        let logs_dir = Self::logs_directory();
        std::fs::create_dir_all(&logs_dir)
            .map_err(|e| format!("Unable to create logs folder: {}", e))?;

        #[cfg(target_os = "windows")]
        {
            Command::new("explorer")
                .arg(&logs_dir)
                .spawn()
                .map_err(|e| format!("Unable to open logs folder: {}", e))?;
        }

        #[cfg(target_os = "macos")]
        {
            Command::new("open")
                .arg(&logs_dir)
                .spawn()
                .map_err(|e| format!("Unable to open logs folder: {}", e))?;
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Command::new("xdg-open")
                .arg(&logs_dir)
                .spawn()
                .map_err(|e| format!("Unable to open logs folder: {}", e))?;
        }

        Ok(())
    }

    fn open_config_directory() -> Result<(), String> {
        let config_dir = Config::config_directory()
            .map_err(|e| format!("Unable to determine config folder: {}", e))?;
        std::fs::create_dir_all(&config_dir)
            .map_err(|e| format!("Unable to create config folder: {}", e))?;

        #[cfg(target_os = "windows")]
        {
            Command::new("explorer")
                .arg(&config_dir)
                .spawn()
                .map_err(|e| format!("Unable to open config folder: {}", e))?;
        }

        #[cfg(target_os = "macos")]
        {
            Command::new("open")
                .arg(&config_dir)
                .spawn()
                .map_err(|e| format!("Unable to open config folder: {}", e))?;
        }

        #[cfg(all(unix, not(target_os = "macos")))]
        {
            Command::new("xdg-open")
                .arg(&config_dir)
                .spawn()
                .map_err(|e| format!("Unable to open config folder: {}", e))?;
        }

        Ok(())
    }

    /// WSL can start or stop at any time, so look again from time to time.
    fn refresh_wsl(&mut self, ctx: &egui::Context) {
        const INTERVAL: Duration = Duration::from_secs(3);
        if self.wsl_checked_at.elapsed() >= INTERVAL {
            self.wsl_network = wsl::detect();
            self.wsl_checked_at = Instant::now();
        }
        ctx.request_repaint_after(INTERVAL);
    }

    fn show_state(&mut self, ui: &mut egui::Ui) {
        let colors = Colors::of(ui);
        let (title, color) = match self.run_state {
            ProxyRunState::Stopped => ("Stopped", colors.muted),
            ProxyRunState::Starting => ("Starting...", colors.warning),
            ProxyRunState::Running => ("Running", colors.success),
            ProxyRunState::Stopping => ("Stopping...", colors.warning),
        };
        let running = self.run_state == ProxyRunState::Running;

        ui.horizontal(|ui| {
            let (dot, _) = ui.allocate_exact_size(egui::vec2(16.0, 16.0), egui::Sense::hover());
            ui.painter().circle_filled(dot.center(), 6.0, color);

            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 2.0;
                ui.label(egui::RichText::new(title).size(20.0).strong());
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Local address 127.0.0.1, port").weak());
                    ui.add_enabled(
                        !self.controls_locked(),
                        egui::DragValue::new(&mut self.config.local_port).speed(1).range(1024..=65535),
                    );
                });
            });

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let button = egui::Button::new(
                    egui::RichText::new(if running { "Stop" } else { "Start" })
                        .size(16.0)
                        .color(egui::Color32::WHITE),
                )
                .fill(if running { colors.stop_fill } else { colors.start_fill })
                .min_size(egui::vec2(120.0, 38.0));
                let settled = matches!(self.run_state, ProxyRunState::Running | ProxyRunState::Stopped);
                if ui.add_enabled(settled, button).clicked() {
                    if running {
                        self.stop_proxy();
                    } else {
                        self.start_proxy();
                    }
                }
            });
        });

        let error = self.error_message.lock().unwrap().clone();
        if !error.is_empty() {
            ui.horizontal_wrapped(|ui| {
                ui.colored_label(colors.error, error);
                if ui.small_button("Dismiss").clicked() {
                    self.error_message.lock().unwrap().clear();
                }
            });
        }
        self.show_pac_state(ui);
    }

    fn show_pac_state(&self, ui: &mut egui::Ui) {
        let Some(resolver) = &self.pac_resolver else {
            return;
        };
        let Some(error) = resolver.load_error() else {
            return;
        };
        let colors = Colors::of(ui);
        if resolver.is_loaded() {
            ui.colored_label(
                colors.warning,
                format!("The PAC file could not be read again, so the previous one is still used. {error}"),
            );
        } else {
            ui.colored_label(
                colors.error,
                format!(
                    "The PAC file is not loaded yet. Trying again every {} s. {error}",
                    PAC_RETRY_INTERVAL.as_secs()
                ),
            );
        }
    }

    fn show_upstream(&mut self, ui: &mut egui::Ui) {
        if self.controls_locked() {
            ui.label(egui::RichText::new("Stop the proxy to change these settings.").weak());
        }

        ui.add_enabled_ui(!self.controls_locked(), |ui| {
            ui.horizontal_wrapped(|ui| {
                let current = std::mem::discriminant(&self.config.proxy_type);
                for (kind, label) in [
                    (ProxyType::HTTP, "HTTP"),
                    (ProxyType::PAC, "PAC file"),
                    (ProxyType::SOCKS5, "SOCKS5"),
                    (ProxyType::SOCKS4, "SOCKS4"),
                    (ProxyType::DIRECT, "None (direct)"),
                ] {
                    let selected = std::mem::discriminant(&kind) == current;
                    if ui.selectable_label(selected, label).clicked() {
                        self.config.proxy_type = kind;
                    }
                }
            });

            match self.config.proxy_type {
                ProxyType::HTTP | ProxyType::SOCKS4 | ProxyType::SOCKS5 => {
                    form(ui, "upstream", |ui| {
                        ui.label("Address");
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.config.proxy_host)
                                    .hint_text("proxy.company.com")
                                    .desired_width(260.0),
                            );
                            ui.label("Port");
                            ui.add(
                                egui::DragValue::new(&mut self.config.proxy_port)
                                    .speed(1)
                                    .range(1..=65535),
                            );
                        });
                        ui.end_row();

                        ui.label("Without proxy");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.config.proxy_bypass)
                                .hint_text("<local>, company.local, 10.0.0.0/8")
                                .desired_width(380.0),
                        )
                        .on_hover_text(
                            "Addresses reached without the proxy, separated by commas.\n\
                             company.local: this name and its subdomains\n\
                             *.company.local: only the subdomains\n\
                             10.0.0.0/8: requests made to an IP address of this network\n\
                             <local>: names without a dot",
                        );
                        ui.end_row();

                        // SOCKS4 only knows a user name
                        let kind = self.config.proxy_type.clone();
                        if matches!(kind, ProxyType::SOCKS4 | ProxyType::SOCKS5) {
                            self.show_username(ui, "optional");
                        }
                        if matches!(kind, ProxyType::SOCKS5) {
                            self.show_password(ui, "optional");
                        }
                    });
                    if let Some(entry) = bypass::first_invalid(&self.config.proxy_bypass) {
                        ui.colored_label(
                            Colors::of(ui).warning,
                            format!("\"{entry}\" is not a name, an IP address or a network, and is ignored."),
                        );
                    }
                }
                ProxyType::PAC => {
                    form(ui, "pac", |ui| {
                        ui.label("File or URL");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.config.proxy_pac_file_location)
                                .hint_text("http://proxy.company.com/proxy.pac")
                                .desired_width(380.0),
                        );
                        ui.end_row();
                    });
                }
                ProxyType::DIRECT => {
                    ui.label("Requests go straight to their destination.");
                }
            }

            // A PAC file usually leads to HTTP proxies, which use the same settings
            if matches!(self.config.proxy_type, ProxyType::HTTP | ProxyType::PAC) {
                self.show_authentication(ui);
            }
        });
    }

    fn show_username(&mut self, ui: &mut egui::Ui, hint: &str) {
        ui.label("Username");
        ui.add(
            egui::TextEdit::singleline(&mut self.config.proxy_username)
                .hint_text(hint)
                .desired_width(260.0),
        );
        ui.end_row();
    }

    fn show_password(&mut self, ui: &mut egui::Ui, hint: &str) {
        ui.label("Password");
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.config.proxy_password)
                    .password(!self.show_password)
                    .hint_text(hint)
                    .desired_width(260.0),
            );
            ui.toggle_value(&mut self.show_password, "Show");
        });
        ui.end_row();
    }

    fn show_authentication(&mut self, ui: &mut egui::Ui) {
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum AuthChoice {
            None,
            WindowsNtlm,
            WindowsKerberos,
            Basic,
        }

        let current = if !self.config.http_auth_enabled {
            AuthChoice::None
        } else if !self.config.use_current_credentials {
            AuthChoice::Basic
        } else if self.config.http_auth_protocol == HttpAuthProtocol::KERBEROS {
            AuthChoice::WindowsKerberos
        } else {
            AuthChoice::WindowsNtlm
        };
        let mut selected = current;

        form(ui, "authentication", |ui| {
            ui.label("Sign-in");
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut selected, AuthChoice::None, "None");
                if cfg!(windows) {
                    ui.selectable_value(&mut selected, AuthChoice::WindowsNtlm, "Windows session (NTLM)");
                    ui.selectable_value(
                        &mut selected,
                        AuthChoice::WindowsKerberos,
                        "Windows session (Kerberos)",
                    );
                }
                ui.selectable_value(&mut selected, AuthChoice::Basic, "Password (BASIC)");
            });
            ui.end_row();

            if selected == AuthChoice::Basic {
                self.show_username(ui, "");
                self.show_password(ui, "");
            }
        });

        if selected != current {
            let config = &mut self.config;
            config.http_auth_enabled = selected != AuthChoice::None;
            config.use_current_credentials =
                matches!(selected, AuthChoice::WindowsNtlm | AuthChoice::WindowsKerberos);
            config.http_auth_protocol = match selected {
                AuthChoice::Basic => HttpAuthProtocol::BASIC,
                AuthChoice::WindowsKerberos => HttpAuthProtocol::KERBEROS,
                AuthChoice::WindowsNtlm | AuthChoice::None => HttpAuthProtocol::NTLM,
            };
            if selected == AuthChoice::None {
                // Saved credentials would switch authentication on again at the next start
                config.proxy_username.clear();
                config.proxy_password.clear();
            }
        }

        if selected == AuthChoice::Basic {
            ui.checkbox(
                &mut self.config.allow_insecure_basic,
                "Send the password to a proxy that does not use HTTPS",
            );
            let warning = Colors::of(ui).warning;
            if !self.config.allow_insecure_basic {
                ui.colored_label(warning, "Tick this box if your company proxy does not use HTTPS, which is the usual case.");
            }
            if !cfg!(windows) {
                ui.colored_label(warning, "The password is saved in plain text in config.toml.");
            }
        }
    }

    fn show_wsl(&mut self, ui: &mut egui::Ui) {
        let colors = Colors::of(ui);
        let mirrored = self.wsl_network == WslNetwork::Mirrored;

        if !mirrored {
            let checkbox = ui
                .checkbox(&mut self.config.listen_wsl, "Also listen on the WSL network")
                .on_hover_text("Opens the port on the WSL network only, not on the local network.");
            if checkbox.changed() {
                if let Some(listener) = &self.wsl_listener {
                    listener.set_enabled(self.config.listen_wsl);
                    if let Err(e) = self.config.save() {
                        tracing::warn!("Configuration save error: {}", e);
                    }
                }
            }
        }

        let running = self.run_state == ProxyRunState::Running;
        let port = self.config.local_port;
        let wsl_status = self.wsl_listener.as_ref().map(|listener| listener.status());
        let (color, text) = if !running {
            (colors.muted, "Start the proxy to use it from WSL.".to_string())
        } else if mirrored {
            (colors.success, format!("WSL can use 127.0.0.1:{port} (mirrored network)."))
        } else if !self.config.listen_wsl {
            (colors.muted, "Only needed if WSL cannot already reach the proxy (default NAT network).".to_string())
        } else {
            match wsl_status {
                Some(WslStatus::Listening(address)) => {
                    (colors.success, format!("Listening for WSL on {address}."))
                }
                Some(WslStatus::Failed(e)) => {
                    (colors.error, format!("Unable to listen for WSL on {e}"))
                }
                _ => (colors.warning, "Waiting for WSL to start.".to_string()),
            }
        };
        ui.colored_label(color, text);

        if !mirrored && !self.config.listen_wsl {
            return;
        }

        let shell = wsl::shell_commands(self.wsl_network, port);
        let docker = wsl::docker_commands(self.wsl_network, port);
        ui.label("Copy these commands, then paste them in a WSL terminal:");
        ui.horizontal_wrapped(|ui| {
            if ui
                .button("Copy for the terminal")
                .on_hover_text(shell.as_str())
                .clicked()
            {
                ui.ctx().copy_text(shell.clone());
                self.status_message =
                    "Terminal commands copied. Add them to ~/.bashrc to keep them.".to_string();
            }
            if ui
                .button("Copy for Docker (pull and push)")
                .on_hover_text(docker.as_str())
                .clicked()
            {
                ui.ctx().copy_text(docker.clone());
                self.status_message =
                    "Docker commands copied. They configure and restart the Docker service in WSL.".to_string();
            }
        });
        egui::CollapsingHeader::new("Show the commands").show(ui, |ui| {
            for (title, commands) in [("Terminal", &shell), ("Docker Engine installed in WSL", &docker)] {
                ui.label(title);
                ui.add(
                    egui::TextEdit::multiline(&mut commands.as_str())
                        .code_editor()
                        .desired_rows(3)
                        .desired_width(f32::INFINITY),
                );
            }
            ui.label("The Docker commands are not for Docker Desktop, which has its own proxy settings.");
            if !mirrored {
                ui.label("If WSL gets no answer, allow WinfoomRust in the Windows firewall.");
            }
        });
    }

    fn show_test(&mut self, ui: &mut egui::Ui) {
        let running = self.run_state == ProxyRunState::Running;
        let testing = matches!(self.test_state, TestState::Running);
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut self.config.proxy_test_url).desired_width(320.0),
            );
            let button = ui
                .add_enabled(running && !testing, egui::Button::new("Test"))
                .on_disabled_hover_text("Start the proxy first.");
            if button.clicked() {
                self.start_test();
            }
            if testing {
                ui.spinner();
            }
        });

        let colors = Colors::of(ui);
        match &self.test_state {
            TestState::Done(Ok(message)) => {
                ui.colored_label(colors.success, message);
            }
            TestState::Done(Err(message)) => {
                ui.colored_label(colors.error, message);
            }
            TestState::Idle | TestState::Running => {}
        }
    }

    fn start_test(&mut self) {
        self.test_state = TestState::Running;
        let config = self.config.clone();
        let pac_resolver = self.pac_resolver.clone();
        let test_result = Arc::clone(&self.test_result);
        let ctx = self.egui_ctx.clone();

        self.runtime.spawn(async move {
            let url = &config.proxy_test_url;
            let pac_details = if let Some(resolver) = pac_resolver {
                match Self::pac_selected_proxy_for_url(url, &resolver).await {
                    Ok(pac) => format!(
                        "\nPAC answer for {}: {}, proxy used: {}",
                        pac.query_url,
                        Self::format_pac_raw_entries(&pac.raw_entries),
                        pac.selected_proxy
                    ),
                    Err(e) => format!("\nPAC file: {}", e),
                }
            } else {
                String::new()
            };

            let result = match Self::test_connection(url, config.local_port).await {
                Ok(info) => Ok(format!("Connection successful. {}{}", info, pac_details)),
                Err(e) => Err(format!("Connection failed. {}{}", e, pac_details)),
            };
            match &result {
                Ok(message) => tracing::info!("{}", message),
                Err(message) => tracing::error!("{}", message),
            }
            *test_result.lock().unwrap() = Some(result);
            ctx.request_repaint();
        });
    }
}

/// Colors that stay readable on both the light and the dark theme.
struct Colors {
    success: egui::Color32,
    warning: egui::Color32,
    error: egui::Color32,
    muted: egui::Color32,
    start_fill: egui::Color32,
    stop_fill: egui::Color32,
}

impl Colors {
    fn of(ui: &egui::Ui) -> Self {
        let rgb = egui::Color32::from_rgb;
        let dark = ui.visuals().dark_mode;
        let pick = |on_dark, on_light| if dark { on_dark } else { on_light };
        Colors {
            success: pick(rgb(95, 200, 125), rgb(20, 120, 55)),
            warning: pick(rgb(235, 180, 80), rgb(145, 85, 0)),
            error: pick(rgb(245, 120, 110), rgb(180, 35, 30)),
            muted: pick(rgb(150, 150, 150), rgb(100, 100, 100)),
            start_fill: rgb(30, 125, 65),
            stop_fill: rgb(175, 50, 45),
        }
    }
}

fn card(ui: &mut egui::Ui, title: &str, content: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::group(ui.style())
        .inner_margin(14)
        .corner_radius(8)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(egui::RichText::new(title).size(16.0).strong());
            content(ui);
        });
    ui.add_space(6.0);
}

/// Two aligned columns: labels, then fields.
fn form(ui: &mut egui::Ui, id: &str, rows: impl FnOnce(&mut egui::Ui)) {
    egui::Grid::new(id)
        .num_columns(2)
        .min_col_width(80.0)
        .spacing([12.0, 8.0])
        .show(ui, rows);
}

impl eframe::App for WinfoomrustApp {
    /// Also called while the window is hidden, unlike `ui`: the tray needs it.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let mut restored_from_tray = false;
        let mut exit_requested_from_tray = false;

        if !self.tray_initialized {
            self.tray_initialized = true;
            match TrayController::create(ctx.clone()) {
                Ok((controller, rx)) => {
                    self._tray_controller = Some(controller);
                    self.tray_events = Some(rx);
                }
                Err(e) => {
                    tracing::error!("{}", e);
                    self.status_message = "Tray initialization error".to_string();
                }
            }
        }

        if let Some(tray_events) = &self.tray_events {
            while let Ok(event) = tray_events.try_recv() {
                match event {
                    TrayEvent::ShowWindow => {
                        restored_from_tray = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    TrayEvent::ExitApp => {
                        exit_requested_from_tray = true;
                    }
                }
            }
        }

        if exit_requested_from_tray {
            self.request_exit(ctx);
        }

        if !self.allow_exit && !restored_from_tray && ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.status_message = "Application minimized to notification area".to_string();
        }

        // On first display, check autostart
        if !self.initialized {
            self.initialized = true;
            if self.config.start_minimized {
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            }
            if self.config.autostart {
                self.start_proxy();
            }
        }

        self.sync_proxy_status_from_events();
        
        // Check if test has a result to display
        if let Some(result) = self.test_result.lock().unwrap().take() {
            self.test_state = TestState::Done(result);
        }
        
        self.refresh_wsl(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = &ui.ctx().clone();

        // Top menu
        egui::Panel::top("top_panel").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Configuration").clicked() {
                        self.show_configuration_window = true;
                        ui.close();
                    }

                    ui.separator();

                    if ui.button("Save configuration").clicked() {
                        match self.config.save() {
                            Ok(_) => {
                                self.status_message = "Configuration saved".to_string();
                                tracing::info!("Configuration saved");
                            }
                            Err(e) => {
                                self.status_message = format!("Error: {}", e);
                                tracing::error!("Config save error: {}", e);
                            }
                        }
                        ui.close();
                    }
                    
                    if ui.add_enabled(!self.controls_locked(), egui::Button::new("Reload configuration")).clicked() {
                        match Config::load() {
                            Ok(mut config) => {
                                if let Some(warning) = config.load_warning.take() {
                                    *self.error_message.lock().unwrap() = warning;
                                }
                                self.config = config;
                                self.status_message = "Configuration reloaded".to_string();
                            }
                            Err(e) => {
                                self.status_message = format!("Error: {}", e);
                            }
                        }
                        ui.close();
                    }
                    
                    ui.separator();
                    
                    if ui.button("Quit").clicked() {
                        self.request_exit(ctx);
                    }
                });

                ui.menu_button("Help", |ui| {
                    if ui.button("Open logs folder").clicked() {
                        match Self::open_logs_directory() {
                            Ok(_) => {
                                self.status_message = "Opening logs folder...".to_string();
                            }
                            Err(e) => {
                                self.status_message = format!("Error: {}", e);
                                tracing::error!("{}", e);
                            }
                        }
                        ui.close();
                    }

                    if ui.button("Open config folder").clicked() {
                        match Self::open_config_directory() {
                            Ok(_) => {
                                self.status_message = "Opening config folder...".to_string();
                            }
                            Err(e) => {
                                self.status_message = format!("Error: {}", e);
                                tracing::error!("{}", e);
                            }
                        }
                        ui.close();
                    }

                    if ui.button("About").clicked() {
                        self.show_about_window = true;
                        ui.close();
                    }
                });
            });
        });

        // Bottom status bar: must come before the central panel, which takes the rest
        egui::Panel::bottom("status_bar").show(ui, |ui| {
            ui.add(egui::Label::new(egui::RichText::new(&self.status_message).weak()).truncate());
        });

        egui::Panel::top("state_panel")
            .frame(egui::Frame::side_top_panel(ui.style()).inner_margin(egui::Margin::symmetric(16, 12)))
            .show(ui, |ui| self.show_state(ui));

        egui::CentralPanel::default()
            .frame(egui::Frame::central_panel(ui.style()).inner_margin(egui::Margin::symmetric(16, 12)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                    card(ui, "Company proxy", |ui| self.show_upstream(ui));
                    card(ui, "Use it from WSL", |ui| self.show_wsl(ui));
                    card(ui, "Check the connection", |ui| self.show_test(ui));
                });
            });

        if self.show_configuration_window {
            let mut open = true;
            egui::Window::new("Application Settings")
                .open(&mut open)
                .resizable(true)
                .default_width(380.0)
                .collapsible(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.add_space(5.0);

                    #[cfg(windows)]
                    if ui
                        .checkbox(&mut self.start_with_windows, "Start with Windows")
                        .on_hover_text("Applied at once. Tick it again if you move winfoomrust.exe.")
                        .changed()
                    {
                        if let Err(e) = startup::set_start_with_windows(self.start_with_windows) {
                            self.status_message = format!("Error: {}", e);
                            tracing::error!("Start with Windows: {}", e);
                        }
                        self.start_with_windows = startup::starts_with_windows();
                    }
                    ui.checkbox(&mut self.config.autostart, "Start the proxy when the application opens");
                    ui.checkbox(&mut self.config.start_minimized, "Open the application minimized");

                    ui.add_space(5.0);
                    ui.separator();
                    ui.add_space(5.0);

                    ui.label(egui::RichText::new("Advanced options").strong());
                    ui.add_space(5.0);

                    ui.horizontal(|ui| {
                        ui.label("Socket timeout (s):");
                        ui.add(egui::DragValue::new(&mut self.config.socket_timeout)
                            .speed(1)
                            .range(5..=300));
                    });

                    ui.horizontal(|ui| {
                        ui.label("Connection timeout (s):");
                        ui.add(egui::DragValue::new(&mut self.config.connect_timeout)
                            .speed(1)
                            .range(5..=120));
                    });

                    ui.horizontal(|ui| {
                        ui.label("Try a failing proxy last for (s):");
                        ui.add(egui::DragValue::new(&mut self.config.blacklist_timeout)
                            .speed(1)
                            .range(0..=3600))
                            .on_hover_text("When a PAC file gives several proxies. 0 keeps the order of the file.");
                    });

                    ui.horizontal(|ui| {
                        ui.label("PAC fresh cache (s):");
                        ui.add(egui::DragValue::new(&mut self.config.pac_cache_ttl_seconds)
                            .speed(1)
                            .range(30..=600));
                    });

                    ui.horizontal(|ui| {
                        ui.label("PAC stale max (s):");
                        ui.add(egui::DragValue::new(&mut self.config.pac_stale_ttl_seconds)
                            .speed(1)
                            .range(60..=3600));
                    });

                    ui.horizontal(|ui| {
                        ui.label("PAC file reload (s, 0 = never):");
                        ui.add(egui::DragValue::new(&mut self.config.pac_refresh_seconds)
                            .speed(10)
                            .range(0..=86400));
                    });

                    ui.add_space(5.0);
                    ui.separator();
                    ui.add_space(5.0);

                    let mut debug_logs_enabled = self.config.log_level.eq_ignore_ascii_case("debug");
                    if ui.checkbox(&mut debug_logs_enabled, "Enable debug logs").changed() {
                        self.config.log_level = if debug_logs_enabled {
                            "debug".to_string()
                        } else {
                            "info".to_string()
                        };
                        self.status_message = format!(
                            "Configured log level: {} (restart required)",
                            self.config.log_level
                        );
                    }

                    ui.label(format!("Configured log level: {}", self.config.log_level));

                    ui.add_space(5.0);
                    ui.separator();
                    ui.add_space(5.0);

                    ui.horizontal(|ui| {
                        if ui.button("💾 Save").clicked() {
                            match self.config.save() {
                                Ok(_) => {
                                    self.status_message = "Configuration saved".to_string();
                                    tracing::info!("Configuration saved");
                                }
                                Err(e) => {
                                    self.status_message = format!("Error: {}", e);
                                    tracing::error!("Config save error: {}", e);
                                }
                            }
                        }

                    });
                });
            if !open {
                self.show_configuration_window = false;
            }
        }

        if self.show_about_window {
            let mut open = true;
            egui::Window::new("About")
                .open(&mut open)
                .resizable(false)
                .collapsible(false)
                .default_width(300.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(10.0);
                        ui.heading("WinfoomRust");
                        ui.add_space(5.0);
                        ui.label(concat!("Version ", env!("CARGO_PKG_VERSION")));
                        ui.add_space(10.0);
                        ui.label("Proxy facade for Windows and WSL");
                        ui.add_space(5.0);
                        ui.label("A local proxy server that forwards requests\nthrough a corporate proxy.");
                        ui.add_space(10.0);
                        ui.hyperlink_to("GitHub Repository", "https://github.com/KilianMahe/WinfoomRust");
                        ui.add_space(10.0);
                    });
                });
            if !open {
                self.show_about_window = false;
            }
        }
    }
}
