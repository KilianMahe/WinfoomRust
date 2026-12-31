// Support for Proxy Auto Config (PAC) — built-in evaluator
use anyhow::Result;
use boa_engine::{Context, JsArgs, JsResult, JsValue, Source, js_string};
use boa_engine::NativeFunction;
use once_cell::sync::Lazy;
use std::env;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as TokioMutex, Notify};

const PAC_NEGATIVE_TTL: Duration = Duration::from_secs(15);
/// Time between two attempts while no PAC file could be loaded.
pub const PAC_RETRY_INTERVAL: Duration = Duration::from_secs(10);
const PAC_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(15);

pub struct PacResolver {
    /// Empty until the file could be loaded
    pac_script: Mutex<Option<String>>,
    pac_url: String,
    /// Why the last loading failed
    load_error: Mutex<Option<String>>,
    state: TokioMutex<PacState>,
    cache_ttl: Duration,
    stale_ttl: Duration,
}

struct PacState {
    cache: HashMap<String, CacheEntry>,
    in_flight: HashMap<String, Arc<Notify>>,
    /// Changes with the script, so that an answer of the old one is not kept
    generation: u64,
}

#[derive(Clone)]
struct CacheEntry {
    stored_at: Instant,
    proxies: Vec<String>,
    kind: CacheEntryKind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CacheEntryKind {
    Positive,
    Negative,
}

struct PacVm {
    script_hash: u64,
    context: Context,
}

static USE_PAC_CONTEXT_CACHE: Lazy<bool> = Lazy::new(|| {
    let flag = env::var("WINFOOM_PAC_CONTEXT_CACHE")
        .unwrap_or_else(|_| "".to_string())
        .to_ascii_lowercase();

    if flag.is_empty() {
        return true;
    }

    !matches!(flag.as_str(), "0" | "false" | "no" | "off")
});

struct PacEvalRequest {
    pac_script: String,
    script_hash: u64,
    url: String,
    host: String,
    respond_to: mpsc::Sender<Result<String>>,
}

/// Keeps the JavaScript engine on one thread that never ends: destroying it at the
/// end of a thread corrupts the memory on Linux.
struct PacWorker {
    tx: mpsc::Sender<PacEvalRequest>,
}

impl PacWorker {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel::<PacEvalRequest>();
        thread::spawn(move || pac_worker_loop(rx));
        Self { tx }
    }

    fn eval(&self, pac_script: &str, url: &str, host: &str) -> Result<String> {
        let (reply_tx, reply_rx) = mpsc::channel();
        let script_hash = hash_pac_script(pac_script);
        let request = PacEvalRequest {
            pac_script: pac_script.to_string(),
            script_hash,
            url: url.to_string(),
            host: host.to_string(),
            respond_to: reply_tx,
        };

        self.tx
            .send(request)
            .map_err(|_| anyhow::anyhow!("PAC worker thread is not available"))?;

        reply_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("PAC worker reply failed"))?
    }
}

static PAC_WORKER: Lazy<PacWorker> = Lazy::new(PacWorker::new);

fn pac_worker_loop(rx: mpsc::Receiver<PacEvalRequest>) {
    let mut vm: Option<PacVm> = None;

    for request in rx {
        let result = (|| -> Result<String> {
            let needs_init = match vm.as_ref() {
                Some(current) => current.script_hash != request.script_hash,
                None => true,
            };

            if needs_init {
                let mut context = Context::default();
                register_pac_helpers(&mut context)?;
                context
                    .eval(Source::from_bytes(request.pac_script.as_bytes()))
                    .map_err(|e| anyhow::anyhow!("PAC script parsing error: {}", e))?;

                vm = Some(PacVm {
                    script_hash: request.script_hash,
                    context,
                });
            }

            let vm_ref = vm.as_mut().expect("PAC VM not initialized");
            let call_script = build_find_proxy_call(&request.url, &request.host);
            let result = vm_ref
                .context
                .eval(Source::from_bytes(call_script.as_bytes()))
                .map_err(|e| anyhow::anyhow!("FindProxyForURL execution error: {}", e))?;

            let result_str = result
                .to_string(&mut vm_ref.context)
                .map_err(|e| anyhow::anyhow!("PAC result to string conversion error: {}", e))?;

            Ok(result_str.to_std_string_escaped())
        })();

        let _ = request.respond_to.send(result);
    }
}
impl PacResolver {
    /// The file is not read yet: see `reload`.
    pub fn new(pac_url: &str, cache_ttl_seconds: u64, stale_ttl_seconds: u64) -> Self {
        PacResolver {
            pac_script: Mutex::new(None),
            pac_url: pac_url.to_string(),
            load_error: Mutex::new(None),
            state: TokioMutex::new(PacState {
                cache: HashMap::new(),
                in_flight: HashMap::new(),
                generation: 0,
            }),
            cache_ttl: Duration::from_secs(cache_ttl_seconds.max(1)),
            stale_ttl: Duration::from_secs(stale_ttl_seconds.max(cache_ttl_seconds.max(1))),
        }
    }

    /// Reads the file. If that fails, the previous one stays in use.
    pub async fn reload(&self) {
        let pac_url = self.pac_url.clone();
        let loaded = tokio::task::spawn_blocking(move || load_pac_script(&pac_url))
            .await
            .unwrap_or_else(|e| Err(anyhow::anyhow!("PAC loading task error: {}", e)));

        match loaded {
            Ok(script) => {
                *self.load_error.lock().unwrap() = None;
                let new_script = {
                    let mut current = self.pac_script.lock().unwrap();
                    let changed = current.as_deref() != Some(script.as_str());
                    if changed {
                        tracing::info!("PAC file loaded ({} bytes) from: {}", script.len(), self.pac_url);
                        tracing::debug!("PAC content:\n{}", script);
                        *current = Some(script);
                    }
                    changed
                };
                if new_script {
                    let mut state = self.state.lock().await;
                    state.cache.clear();
                    state.generation += 1;
                }
            }
            Err(e) => {
                let error = format!("{:#}", e);
                let mut last = self.load_error.lock().unwrap();
                // The same failure may come back every few seconds
                if last.as_ref() != Some(&error) {
                    tracing::warn!("Unable to load the PAC file: {}", error);
                }
                *last = Some(error);
            }
        }
    }

    /// Reads the file again from time to time, and more often until it is loaded.
    pub async fn keep_loaded(&self, refresh_seconds: u64) {
        loop {
            if !self.is_loaded() {
                tokio::time::sleep(PAC_RETRY_INTERVAL).await;
            } else if refresh_seconds > 0 {
                tokio::time::sleep(Duration::from_secs(refresh_seconds.max(60))).await;
            } else {
                return;
            }
            self.reload().await;
        }
    }

    pub fn is_loaded(&self) -> bool {
        self.pac_script.lock().unwrap().is_some()
    }

    pub fn load_error(&self) -> Option<String> {
        self.load_error.lock().unwrap().clone()
    }

    /// Resolves proxies for a given URL
    pub async fn resolve(self: &Arc<Self>, url: &str) -> Result<Vec<String>> {
        if !self.is_loaded() {
            let cause = self.load_error().unwrap_or_default();
            anyhow::bail!("The PAC file is not loaded yet. {}", cause);
        }
        let key = cache_key(url);

        loop {
            let mut state = self.state.lock().await;

            if let Some((cached, is_fresh)) =
                get_cached_from_state(&mut state, &key, self.cache_ttl, self.stale_ttl)
            {
                if is_fresh {
                    tracing::debug!(
                        "PAC cache hit (fresh) for key={} (url={})",
                        key,
                        url
                    );
                    return Ok(cached);
                }

                tracing::debug!(
                    "PAC cache hit (stale) for key={} (url={}), background refresh",
                    key,
                    url
                );

                self.spawn_refresh_if_needed(&mut state, &key, url);

                return Ok(cached);
            }

            if let Some(notify) = state.in_flight.get(&key).cloned() {
                // Created before the lock is released, or the wake-up could be missed
                let notified = notify.notified();
                drop(state);
                notified.await;
                continue;
            }

            let notify = Arc::new(Notify::new());
            state.in_flight.insert(key.clone(), Arc::clone(&notify));
            drop(state);

            return self.resolve_for_key(key, url.to_string()).await;
        }
    }

    fn spawn_refresh_if_needed(
        self: &Arc<Self>,
        state: &mut PacState,
        key: &str,
        url: &str,
    ) {
        if state.in_flight.contains_key(key) {
            return;
        }

        let notify = Arc::new(Notify::new());
        state.in_flight.insert(key.to_string(), Arc::clone(&notify));

        let resolver = Arc::clone(self);
        let refresh_url = url.to_string();
        let refresh_key = key.to_string();
        tokio::spawn(async move {
            let _ = resolver.resolve_for_key(refresh_key, refresh_url).await;
        });
    }

    pub async fn prewarm(self: &Arc<Self>, urls: &[String]) {
        for url in urls {
            let _ = self.resolve(url).await;
        }
    }

    async fn resolve_for_key(self: &Arc<Self>, key: String, url: String) -> Result<Vec<String>> {
        let generation = self.state.lock().await.generation;
        let resolver = Arc::clone(self);
        let url_for_blocking = url.clone();
        let resolved = tokio::task::spawn_blocking(move || resolver.resolve_blocking(&url_for_blocking)).await;

        let (result, kind) = match resolved {
            Ok(Ok(proxies)) => (proxies, CacheEntryKind::Positive),
            Ok(Err(e)) => {
                tracing::error!("Error during proxy resolution: {:?}", e);
                (vec!["DIRECT".to_string()], CacheEntryKind::Negative)
            }
            Err(e) => {
                tracing::error!("PAC spawn_blocking task error: {}", e);
                (vec!["DIRECT".to_string()], CacheEntryKind::Negative)
            }
        };

        let mut state = self.state.lock().await;
        if state.generation == generation {
            state.cache.insert(
                key.clone(),
                CacheEntry {
                    stored_at: Instant::now(),
                    proxies: result.clone(),
                    kind,
                },
            );
        }

        if let Some(notify) = state.in_flight.remove(&key) {
            notify.notify_waiters();
        }

        Ok(result)
    }

    fn resolve_blocking(&self, url: &str) -> Result<Vec<String>> {
        // Copied, so that a slow evaluation does not hold the lock
        let pac_script = self
            .pac_script
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| anyhow::anyhow!("The PAC file is not loaded"))?;

        // Normalize URL: add trailing '/' if path is empty
        let normalized_url = normalize_url_path(url);
        let effective_url = normalized_url.as_deref().unwrap_or(url);

        if normalized_url.is_some() {
            tracing::debug!("URL normalized for PAC: '{}' -> '{}'", url, effective_url);
        }

        // Extract host from URL
        let host = extract_host(effective_url);

        tracing::debug!("PAC evaluation for URL='{}', host='{}'", effective_url, host);

        // Evaluate PAC script with boa_engine
        let result = evaluate_pac_script(&pac_script, effective_url, &host)?;

        tracing::debug!("PAC FindProxyForURL('{}', '{}') => '{}'", effective_url, host, result);

        // Parse PAC result (e.g.: "PROXY proxy:8080; DIRECT")
        let proxy_list = parse_pac_result(&result);

        if proxy_list.is_empty() {
            tracing::warn!("No proxy found for: {}", url);
            Ok(vec!["DIRECT".to_string()])
        } else {
            tracing::debug!("Proxies found for {}: {:?}", url, proxy_list);
            Ok(proxy_list)
        }
    }
}

// ─── PAC file loading ───────────────────────────────────────────────────────────────

/// Loads the file, and refuses an error or sign-in page served in its place.
fn load_pac_script(pac_url: &str) -> Result<String> {
    let script = read_pac_script(pac_url)?;
    if !script.contains("FindProxyForURL") {
        anyhow::bail!("{} is not a PAC file: FindProxyForURL is missing", pac_url.trim());
    }
    Ok(script)
}

fn read_pac_script(pac_url: &str) -> Result<String> {
    let trimmed = pac_url.trim();

    if trimmed.is_empty() {
        return Err(anyhow::anyhow!("PAC file URL is empty"));
    }

    // Remote URL (http/https)
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        tracing::debug!("Downloading PAC file from: {}", trimmed);
        return download_remote_pac_script(trimmed);
    }

    // Local file — convert path
    let file_path = if trimmed.starts_with("file:///") {
        let path = trimmed.strip_prefix("file:///").unwrap();
        path.replace('/', "\\")
    } else if trimmed.starts_with("file://") {
        let path = trimmed.strip_prefix("file://").unwrap();
        path.to_string()
    } else {
        // Raw path (e.g.: C:\Users\...\file.pac)
        trimmed.to_string()
    };

    tracing::debug!("Reading local PAC file: {}", file_path);
    let content = std::fs::read_to_string(&file_path)
        .map_err(|e| anyhow::anyhow!("PAC file read error '{}': {}", file_path, e))?;
    Ok(content)
}

fn download_remote_pac_script(url: &str) -> Result<String> {
    let url_owned = url.to_string();
    let join_handle = std::thread::Builder::new()
        .name("pac-download".to_string())
        .spawn(move || -> Result<String> {
            // Never through a proxy: the one of the system may be this application
            let response = reqwest::blocking::Client::builder()
                .no_proxy()
                .timeout(PAC_DOWNLOAD_TIMEOUT)
                .build()
                .and_then(|client| client.get(&url_owned).send())
                .and_then(|response| response.error_for_status())
                .map_err(|e| anyhow::Error::from(e).context("PAC download error"))?;

            response
                .text()
                .map_err(|e| anyhow::anyhow!("PAC content read error from {}: {}", url_owned, e))
        })
        .map_err(|e| anyhow::anyhow!("Unable to start PAC download thread: {}", e))?;

    join_handle
        .join()
        .map_err(|_| anyhow::anyhow!("PAC download thread panicked"))?
}

// ─── PAC JavaScript evaluation ──────────────────────────────────────────────────────────

fn evaluate_pac_script(pac_script: &str, url: &str, host: &str) -> Result<String> {
    if !*USE_PAC_CONTEXT_CACHE {
        return evaluate_pac_script_uncached(pac_script, url, host);
    }

    PAC_WORKER.eval(pac_script, url, host)
}

fn evaluate_pac_script_uncached(pac_script: &str, url: &str, host: &str) -> Result<String> {
    let mut context = Context::default();

    // Register PAC helper functions
    register_pac_helpers(&mut context)?;

    // Load the PAC script
    context
        .eval(Source::from_bytes(pac_script.as_bytes()))
        .map_err(|e| anyhow::anyhow!("PAC script parsing error: {}", e))?;

    // Call FindProxyForURL(url, host)
    let call_script = build_find_proxy_call(url, host);

    let result = context
        .eval(Source::from_bytes(call_script.as_bytes()))
        .map_err(|e| anyhow::anyhow!("FindProxyForURL execution error: {}", e))?;

    let result_str = result
        .to_string(&mut context)
        .map_err(|e| anyhow::anyhow!("PAC result to string conversion error: {}", e))?;

    Ok(result_str.to_std_string_escaped())
}

fn build_find_proxy_call(url: &str, host: &str) -> String {
    format!(
        "FindProxyForURL(\"{}\", \"{}\")",
        url.replace('\\', "\\\\").replace('"', "\\\""),
        host.replace('\\', "\\\\").replace('"', "\\\"")
    )
}

fn hash_pac_script(pac_script: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    pac_script.hash(&mut hasher);
    hasher.finish()
}

fn register_pac_helpers(context: &mut Context) -> Result<()> {
    fn register(
        context: &mut Context,
        name: &'static str,
        length: usize,
        func: fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>,
    ) -> Result<()> {
        context
            .register_global_builtin_callable(
                js_string!(name),
                length,
                NativeFunction::from_fn_ptr(func),
            )
            .map_err(|e| anyhow::anyhow!("Error registering {}: {}", name, e))
    }

    register(context, "isPlainHostName", 1, pac_is_plain_host_name)?;
    register(context, "dnsDomainIs", 2, pac_dns_domain_is)?;
    register(context, "localHostOrDomainIs", 2, pac_local_host_or_domain_is)?;
    register(context, "isResolvable", 1, pac_is_resolvable)?;
    register(context, "isInNet", 3, pac_is_in_net)?;
    register(context, "dnsResolve", 1, pac_dns_resolve)?;
    register(context, "myIpAddress", 0, pac_my_ip_address)?;
    register(context, "dnsDomainLevels", 1, pac_dns_domain_levels)?;
    register(context, "shExpMatch", 2, pac_sh_exp_match)?;
    register(context, "alert", 1, pac_alert)?;
    install_pac_time_helpers(context)?;

    Ok(())
}

const PAC_TIME_HELPERS_JS: &str = r#"
const __WINFOOM_WEEKDAYS = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
const __WINFOOM_MONTHS = ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"];

function __winfoomArray(args) {
    return Array.prototype.slice.call(args);
}

function __winfoomMaybeStripGmt(values) {
    if (values.length === 0) {
        return { values: values, gmt: false };
    }

    const last = String(values[values.length - 1]).toUpperCase();
    if (last === "GMT") {
        return { values: values.slice(0, values.length - 1), gmt: true };
    }

    return { values: values, gmt: false };
}

function __winfoomNow(gmt) {
    const now = new Date();
    return {
        weekday: gmt ? now.getUTCDay() : now.getDay(),
        day: gmt ? now.getUTCDate() : now.getDate(),
        month: gmt ? now.getUTCMonth() : now.getMonth(),
        year: gmt ? now.getUTCFullYear() : now.getFullYear(),
        hour: gmt ? now.getUTCHours() : now.getHours(),
        minute: gmt ? now.getUTCMinutes() : now.getMinutes(),
        second: gmt ? now.getUTCSeconds() : now.getSeconds()
    };
}

function __winfoomMonthIndex(value) {
    const idx = __WINFOOM_MONTHS.indexOf(String(value).toUpperCase());
    return idx >= 0 ? idx : null;
}

function __winfoomWeekdayIndex(value) {
    const idx = __WINFOOM_WEEKDAYS.indexOf(String(value).toUpperCase());
    return idx >= 0 ? idx : null;
}

function __winfoomIsYear(value) {
    return typeof value === "number" && Number.isInteger(value) && value >= 1000;
}

function __winfoomIsDay(value) {
    return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 31;
}

function __winfoomWrapRange(current, start, end) {
    if (start <= end) {
        return current >= start && current <= end;
    }

    return current >= start || current <= end;
}

function weekdayRange() {
    const parsed = __winfoomMaybeStripGmt(__winfoomArray(arguments));
    const values = parsed.values;
    if (values.length === 0 || values.length > 2) {
        return false;
    }

    const start = __winfoomWeekdayIndex(values[0]);
    const end = values.length === 1 ? start : __winfoomWeekdayIndex(values[1]);
    if (start === null || end === null) {
        return false;
    }

    return __winfoomWrapRange(__winfoomNow(parsed.gmt).weekday, start, end);
}

function timeRange() {
    const parsed = __winfoomMaybeStripGmt(__winfoomArray(arguments));
    const values = parsed.values;
    if (![1, 2, 4, 6].includes(values.length)) {
        return false;
    }

    const now = __winfoomNow(parsed.gmt);
    const current = now.hour * 3600 + now.minute * 60 + now.second;

    let start;
    let end;
    if (values.length === 1) {
        start = Number(values[0]) * 3600;
        end = start + 3599;
    } else if (values.length === 2) {
        start = Number(values[0]) * 3600;
        end = Number(values[1]) * 3600 + 3599;
    } else if (values.length === 4) {
        start = Number(values[0]) * 3600 + Number(values[1]) * 60;
        end = Number(values[2]) * 3600 + Number(values[3]) * 60 + 59;
    } else {
        start = Number(values[0]) * 3600 + Number(values[1]) * 60 + Number(values[2]);
        end = Number(values[3]) * 3600 + Number(values[4]) * 60 + Number(values[5]);
    }

    if (![start, end].every(Number.isFinite)) {
        return false;
    }

    return __winfoomWrapRange(current, start, end);
}

function dateRange() {
    const parsed = __winfoomMaybeStripGmt(__winfoomArray(arguments));
    const values = parsed.values;
    if (![1, 2, 4, 6].includes(values.length)) {
        return false;
    }

    const now = __winfoomNow(parsed.gmt);
    const todayMonthDay = now.month * 100 + now.day;
    const todayYearMonth = now.year * 100 + (now.month + 1);
    const todayFull = now.year * 10000 + (now.month + 1) * 100 + now.day;

    if (values.length === 1) {
        const month = __winfoomMonthIndex(values[0]);
        if (month !== null) {
            return now.month === month;
        }
        if (__winfoomIsYear(values[0])) {
            return now.year === Number(values[0]);
        }
        if (__winfoomIsDay(values[0])) {
            return now.day === Number(values[0]);
        }
        return false;
    }

    if (values.length === 2) {
        const monthStart = __winfoomMonthIndex(values[0]);
        const monthEnd = __winfoomMonthIndex(values[1]);
        if (monthStart !== null && monthEnd !== null) {
            return __winfoomWrapRange(now.month, monthStart, monthEnd);
        }
        if (__winfoomIsYear(values[0]) && __winfoomIsYear(values[1])) {
            return __winfoomWrapRange(now.year, Number(values[0]), Number(values[1]));
        }
        if (__winfoomIsDay(values[0]) && __winfoomIsDay(values[1])) {
            return __winfoomWrapRange(now.day, Number(values[0]), Number(values[1]));
        }
        if (__winfoomIsDay(values[0]) && monthStart !== null) {
            return now.day === Number(values[0]) && now.month === monthStart;
        }
        if (monthStart !== null && __winfoomIsYear(values[1])) {
            return now.month === monthStart && now.year === Number(values[1]);
        }
        return false;
    }

    if (values.length === 4) {
        const startMonth = __winfoomMonthIndex(values[1]);
        const endMonth = __winfoomMonthIndex(values[3]);
        const firstMonth = __winfoomMonthIndex(values[0]);
        const thirdMonth = __winfoomMonthIndex(values[2]);

        if (__winfoomIsDay(values[0]) && startMonth !== null
            && __winfoomIsDay(values[2]) && endMonth !== null) {
            const start = startMonth * 100 + Number(values[0]);
            const end = endMonth * 100 + Number(values[2]);
            return __winfoomWrapRange(todayMonthDay, start, end);
        }

        if (firstMonth !== null && __winfoomIsYear(values[1])
            && thirdMonth !== null && __winfoomIsYear(values[3])) {
            const start = Number(values[1]) * 100 + (firstMonth + 1);
            const end = Number(values[3]) * 100 + (thirdMonth + 1);
            return __winfoomWrapRange(todayYearMonth, start, end);
        }

        return false;
    }

    const startMonth = __winfoomMonthIndex(values[1]);
    const endMonth = __winfoomMonthIndex(values[4]);
    if (!__winfoomIsDay(values[0]) || startMonth === null || !__winfoomIsYear(values[2])
        || !__winfoomIsDay(values[3]) || endMonth === null || !__winfoomIsYear(values[5])) {
        return false;
    }

    const start = Number(values[2]) * 10000 + (startMonth + 1) * 100 + Number(values[0]);
    const end = Number(values[5]) * 10000 + (endMonth + 1) * 100 + Number(values[3]);
    return __winfoomWrapRange(todayFull, start, end);
}
"#;

fn install_pac_time_helpers(context: &mut Context) -> Result<()> {
    context
        .eval(Source::from_bytes(PAC_TIME_HELPERS_JS.as_bytes()))
        .map_err(|e| anyhow::anyhow!("PAC helper runtime error: {}", e))?;
    Ok(())
}

// ─── PAC helper function implementations ─────────────────────────────────────────────

/// isPlainHostName(host) — true if hostname does not contain a dot
fn pac_is_plain_host_name(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let host = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();
    Ok(JsValue::Boolean(!host.contains('.')))
}

/// dnsDomainIs(host, domain) — true if host ends with domain
fn pac_dns_domain_is(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let host = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();
    let domain = args.get_or_undefined(1)
        .to_string(context)?
        .to_std_string_escaped();
    Ok(JsValue::Boolean(
        host.to_ascii_lowercase().ends_with(&domain.to_ascii_lowercase()),
    ))
}

/// localHostOrDomainIs(host, hostdom)
fn pac_local_host_or_domain_is(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let host = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped()
        .to_ascii_lowercase();
    let hostdom = args.get_or_undefined(1)
        .to_string(context)?
        .to_std_string_escaped()
        .to_ascii_lowercase();
    Ok(JsValue::Boolean(host == hostdom || hostdom.starts_with(&format!("{}.", host))))
}

/// isResolvable(host) — true if hostname can be resolved via DNS
fn pac_is_resolvable(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let host = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();
    let resolvable = format!("{}:0", host)
        .to_socket_addrs()
        .map(|mut addrs| addrs.next().is_some())
        .unwrap_or(false);
    Ok(JsValue::Boolean(resolvable))
}

/// isInNet(host, pattern, mask) — true if resolved IP is in the subnet
fn pac_is_in_net(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let host = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();
    let pattern = args.get_or_undefined(1)
        .to_string(context)?
        .to_std_string_escaped();
    let mask = args.get_or_undefined(2)
        .to_string(context)?
        .to_std_string_escaped();

    let result = (|| -> Option<bool> {
        let host_ip = resolve_host_to_ipv4(&host)?;
        let pattern_ip: std::net::Ipv4Addr = pattern.parse().ok()?;
        let mask_ip: std::net::Ipv4Addr = mask.parse().ok()?;

        let host_bits = u32::from(host_ip);
        let pattern_bits = u32::from(pattern_ip);
        let mask_bits = u32::from(mask_ip);

        Some((host_bits & mask_bits) == (pattern_bits & mask_bits))
    })();

    Ok(JsValue::Boolean(result.unwrap_or(false)))
}

/// dnsResolve(host) — resolves hostname to IP address
fn pac_dns_resolve(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let host = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();

    match resolve_host_to_ipv4(&host) {
        Some(ip) => Ok(JsValue::String(js_string!(ip.to_string()))),
        None => Ok(JsValue::null()),
    }
}

/// myIpAddress() — returns the local IP address
fn pac_my_ip_address(_this: &JsValue, _args: &[JsValue], _context: &mut Context) -> JsResult<JsValue> {
    let ip = get_local_ip().unwrap_or_else(|| "127.0.0.1".to_string());
    Ok(JsValue::String(js_string!(ip)))
}

/// dnsDomainLevels(host) — returns the number of dots in the hostname
fn pac_dns_domain_levels(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let host = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();
    let count = host.chars().filter(|&c| c == '.').count();
    Ok(JsValue::Integer(count as i32))
}

/// shExpMatch(str, shexp) — shell expression match (glob)
fn pac_sh_exp_match(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let s = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();
    let pattern = args.get_or_undefined(1)
        .to_string(context)?
        .to_std_string_escaped();

    let matched = sh_exp_match(&s, &pattern);
    Ok(JsValue::Boolean(matched))
}

/// weekdayRange — simplified, always returns true
#[allow(dead_code)]
fn pac_weekday_range(_this: &JsValue, _args: &[JsValue], _context: &mut Context) -> JsResult<JsValue> {
    Ok(JsValue::Boolean(true))
}

/// dateRange — simplified, always returns true
#[allow(dead_code)]
fn pac_date_range(_this: &JsValue, _args: &[JsValue], _context: &mut Context) -> JsResult<JsValue> {
    Ok(JsValue::Boolean(true))
}

/// timeRange — simplified, always returns true
#[allow(dead_code)]
fn pac_time_range(_this: &JsValue, _args: &[JsValue], _context: &mut Context) -> JsResult<JsValue> {
    Ok(JsValue::Boolean(true))
}

/// alert(msg) — logs the message for debugging
fn pac_alert(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let msg = args.get_or_undefined(0)
        .to_string(context)?
        .to_std_string_escaped();
    tracing::debug!("PAC alert: {}", msg);
    Ok(JsValue::undefined())
}

// ─── Utility functions ─────────────────────────────────────────────────────────────

/// Implementation of shExpMatch (shell expression / glob matching)
pub fn sh_exp_match(s: &str, pattern: &str) -> bool {
    // Convert glob pattern to regex
    let mut regex_str = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => regex_str.push_str(".*"),
            '?' => regex_str.push('.'),
            '.' => regex_str.push_str("\\."),
            '\\' => regex_str.push_str("\\\\"),
            '^' | '$' | '|' | '+' | '(' | ')' | '[' | ']' | '{' | '}' => {
                regex_str.push('\\');
                regex_str.push(ch);
            }
            _ => regex_str.push(ch),
        }
    }
    regex_str.push('$');

    match regex::Regex::new(&regex_str) {
        Ok(re) => re.is_match(s),
        Err(_) => false,
    }
}

/// DNS resolution host -> IPv4
fn resolve_host_to_ipv4(host: &str) -> Option<std::net::Ipv4Addr> {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return Some(ip);
    }

    format!("{}:0", host)
        .to_socket_addrs()
        .ok()?
        .filter_map(|addr| match addr.ip() {
            IpAddr::V4(v4) => Some(v4),
            _ => None,
        })
        .next()
}

/// Get the local IP address
fn get_local_ip() -> Option<String> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:53").ok()?;
    let local_addr = socket.local_addr().ok()?;
    Some(local_addr.ip().to_string())
}

/// Extract the host from a URL
fn extract_host(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            return host.to_string();
        }
    }
    url.to_string()
}

/// Parse PAC result (e.g.: "PROXY proxy:8080; DIRECT" -> vec!["PROXY proxy:8080", "DIRECT"])
fn parse_pac_result(result: &str) -> Vec<String> {
    result
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

// ─── Cache et helpers ────────────────────────────────────────────────────────

/// A PAC file may give another answer for each host, so nothing is shared between
/// the hosts of a domain.
fn cache_key(url: &str) -> String {
    if let Ok(parsed) = url::Url::parse(url) {
        if let Some(host) = parsed.host_str() {
            let port = parsed.port_or_known_default().unwrap_or(0);
            return format!("{}://{}:{}", parsed.scheme(), host.to_ascii_lowercase(), port);
        }
    }

    url.to_ascii_lowercase()
}

fn get_cached_from_state(
    state: &mut PacState,
    key: &str,
    cache_ttl: Duration,
    stale_ttl: Duration,
) -> Option<(Vec<String>, bool)> {
    if let Some(entry) = state.cache.get(key) {
        if let Some(result) = cache_entry_status(entry, cache_ttl, stale_ttl) {
            return Some(result);
        }
    }
    state.cache.remove(key);

    None
}

fn cache_entry_status(
    entry: &CacheEntry,
    cache_ttl: Duration,
    stale_ttl: Duration,
) -> Option<(Vec<String>, bool)> {
    let age = entry.stored_at.elapsed();

    if entry.kind == CacheEntryKind::Negative {
        if age <= PAC_NEGATIVE_TTL {
            return Some((entry.proxies.clone(), true));
        }
        return None;
    }

    if age <= cache_ttl {
        Some((entry.proxies.clone(), true))
    } else if age <= stale_ttl {
        Some((entry.proxies.clone(), false))
    } else {
        None
    }
}

/// Normalizes the URL path: if the path is empty, adds a trailing `/`.
fn normalize_url_path(url: &str) -> Option<String> {
    if let Ok(mut parsed) = url::Url::parse(url) {
        if parsed.path().is_empty() || parsed.path() == "" {
            parsed.set_path("/");
            return Some(parsed.to_string());
        }
        let original_has_slash = url.contains("://")
            && url[url.find("://").unwrap() + 3..].contains('/');
        if !original_has_slash && parsed.path() == "/" {
            return Some(parsed.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{evaluate_pac_script, load_pac_script, parse_pac_result, sh_exp_match, PacResolver};
    use std::io::{Read, Write};
    use std::sync::Arc;

    /// Serves one response, and returns the URL to ask for.
    fn serve_once(status: &'static str, body: &'static str) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/proxy.pac", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 4096]);
            let _ = write!(
                stream,
                "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status,
                body.len(),
                body
            );
        });
        url
    }

    const PAC: &str = "function FindProxyForURL(url, host) { \
        return host == 'intranet.corp.com' ? 'DIRECT' : 'PROXY p:8080'; }";

    #[tokio::test]
    async fn hosts_of_one_domain_keep_their_own_answer() {
        let url = serve_once("200 OK", PAC);
        let resolver = Arc::new(PacResolver::new(&url, 300, 900));
        resolver.reload().await;
        // Twice, so that the second answers come from the cache
        for _ in 0..2 {
            assert_eq!(resolver.resolve("https://intranet.corp.com/").await.unwrap(), ["DIRECT"]);
            assert_eq!(resolver.resolve("https://www.corp.com/").await.unwrap(), ["PROXY p:8080"]);
        }
    }

    #[tokio::test]
    async fn a_reload_replaces_the_answers_and_a_failure_keeps_them() {
        let path = std::env::temp_dir().join(format!("winfoomrust-{}.pac", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let resolver = Arc::new(PacResolver::new(path.to_str().unwrap(), 300, 900));

        // Not ready yet: an error, and not a direct connection
        resolver.reload().await;
        assert!(resolver.load_error().is_some());
        assert!(resolver.resolve("https://www.corp.com/").await.is_err());

        for (content, expected, failed) in [
            (PAC, "PROXY p:8080", false),
            (&PAC.replace("p:8080", "q:8080"), "PROXY q:8080", false),
            ("<html>Sign in</html>", "PROXY q:8080", true),
        ] {
            std::fs::write(&path, content).unwrap();
            resolver.reload().await;
            assert_eq!(resolver.load_error().is_some(), failed);
            assert_eq!(resolver.resolve("https://www.corp.com/").await.unwrap(), [expected]);
        }
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn only_a_pac_file_is_accepted() {
        assert!(load_pac_script(&serve_once("200 OK", PAC)).is_ok());
        assert!(load_pac_script(&serve_once("404 Not Found", PAC)).is_err());
        assert!(load_pac_script(&serve_once("200 OK", "<html>Sign in</html>")).is_err());
    }

    fn eval_temporal_guard(expression: &str) -> String {
        let script = format!(
            "function FindProxyForURL(url, host) {{ return ({}) ? 'DIRECT' : 'PROXY blocked:8080'; }}",
            expression
        );

        evaluate_pac_script(&script, "https://example.com/", "example.com").unwrap()
    }

    #[test]
    fn sh_exp_match_supports_wildcards() {
        assert!(sh_exp_match("intranet.example.com", "*.example.com"));
        assert!(!sh_exp_match("intranet.example.net", "*.example.com"));
    }

    #[test]
    fn parse_pac_result_splits_multiple_entries() {
        let entries = parse_pac_result("PROXY proxy:8080; DIRECT; SOCKS socks:1080");
        assert_eq!(entries, vec!["PROXY proxy:8080", "DIRECT", "SOCKS socks:1080"]);
    }

    #[test]
    fn weekday_range_helper_is_available() {
        assert_eq!(eval_temporal_guard("weekdayRange('SUN', 'SAT')"), "DIRECT");
    }

    #[test]
    fn date_range_helper_is_available() {
        assert_eq!(eval_temporal_guard("dateRange('JAN', 'DEC')"), "DIRECT");
    }

    #[test]
    fn time_range_helper_is_available() {
        assert_eq!(eval_temporal_guard("timeRange(0, 23)"), "DIRECT");
    }
}
