//! Pure-Rust browser state & UX foundations for HostNavik:
//! - Tabs (`TabManager`: create/close/switch/pin/mute/reorder/zoom/crash-recovery/session restore)
//! - History (`HistoryStore`: bounded FIFO cap, search, delete, private-mode exclusion)
//! - Bookmarks (`BookmarkStore`: folders, CRUD, search, JSON export/import)
//! - Downloads (`DownloadManager`: policy-gated queue, status, cancel, clear)
//! - Settings (`BrowserSettings`: typed defaults, dark mode / color scheme, zoom)
//! - Find-in-page (`find_in_page`: case-sensitive/insensitive, snippets, next/prev)
//! - Keyboard shortcuts (`ShortcutRegistry`: defaults, conflict detection, rebind)
//! - Multi-profile & Private Mode (`ProfileManager`: isolated IDs, ephemeral wipe)
//! - DevTools foundation (`DevToolsState`: bounded ring buffers + memory shrink)

use crate::permissions::DownloadPolicy;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::Path;

pub const DEFAULT_ZOOM_PERCENT: u16 = 100;
pub const MIN_ZOOM_PERCENT: u16 = 25;
pub const MAX_ZOOM_PERCENT: u16 = 500;
pub const DEFAULT_HISTORY_CAP: usize = 5_000;
pub const DEFAULT_CONSOLE_CAP: usize = 500;
pub const DEFAULT_NETWORK_CAP: usize = 500;

/// Clamp zoom percentage strictly into `[25, 500]`.
pub fn clamp_zoom(percent: u16) -> u16 {
    percent.clamp(MIN_ZOOM_PERCENT, MAX_ZOOM_PERCENT)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorScheme {
    System,
    Light,
    Dark,
}

impl ColorScheme {
    pub fn css_value(self) -> &'static str {
        match self {
            Self::System => "light dark",
            Self::Light => "light",
            Self::Dark => "dark",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowserSettings {
    pub homepage: String,
    pub search_engine_url: String,
    pub default_zoom_percent: u16,
    pub color_scheme: ColorScheme,
    pub block_trackers: bool,
    pub do_not_track: bool,
    pub javascript_enabled: bool,
    pub restore_session_on_startup: bool,
    pub per_page_rss_limit_mb: u64,
    pub download_dir: Option<String>,
    pub proxy_url: Option<String>,
}

impl Default for BrowserSettings {
    fn default() -> Self {
        Self {
            homepage: "about:blank".into(),
            search_engine_url: "https://duckduckgo.com/?q={query}".into(),
            default_zoom_percent: DEFAULT_ZOOM_PERCENT,
            color_scheme: ColorScheme::System,
            block_trackers: true,
            do_not_track: true,
            javascript_enabled: true,
            restore_session_on_startup: true,
            per_page_rss_limit_mb: 256,
            download_dir: None,
            proxy_url: None,
        }
    }
}

impl BrowserSettings {
    pub fn set_default_zoom(&mut self, percent: u16) {
        self.default_zoom_percent = clamp_zoom(percent);
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_ZOOM_PERCENT..=MAX_ZOOM_PERCENT).contains(&self.default_zoom_percent) {
            return Err("settings: default_zoom_percent out of 25..=500".into());
        }
        if self.per_page_rss_limit_mb < 32 || self.per_page_rss_limit_mb > 16384 {
            return Err("settings: per_page_rss_limit_mb out of 32..=16384".into());
        }
        if !self.search_engine_url.is_empty()
            && !self.search_engine_url.starts_with("https://")
        {
            return Err("settings: search_engine_url must use https://".into());
        }
        Ok(())
    }
}

// ============================================================================
// Tabs & Session Restore / Crash Recovery
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TabEntry {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub pinned: bool,
    pub muted: bool,
    pub private: bool,
    pub crashed: bool,
    pub crash_count: u32,
    pub zoom_percent: u16,
    pub worker_pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSnapshot {
    pub version: u32,
    pub active_tab_id: Option<u64>,
    pub tabs: Vec<TabEntry>,
}

#[derive(Debug, Clone, Default)]
pub struct TabManager {
    next_id: u64,
    active_id: Option<u64>,
    tabs: Vec<TabEntry>,
}

impl TabManager {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            active_id: None,
            tabs: Vec::new(),
        }
    }

    pub fn create_tab(&mut self, url: &str, private: bool) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.tabs.push(TabEntry {
            id,
            url: url.to_string(),
            title: String::new(),
            pinned: false,
            muted: false,
            private,
            crashed: false,
            crash_count: 0,
            zoom_percent: DEFAULT_ZOOM_PERCENT,
            worker_pid: None,
        });
        self.active_id = Some(id);
        id
    }

    pub fn close_tab(&mut self, id: u64) -> Option<TabEntry> {
        let pos = self.tabs.iter().position(|t| t.id == id)?;
        let removed = self.tabs.remove(pos);
        if self.active_id == Some(id) {
            self.active_id = self
                .tabs
                .get(pos.min(self.tabs.len().saturating_sub(1)))
                .map(|t| t.id);
        }
        Some(removed)
    }

    pub fn switch_to(&mut self, id: u64) -> bool {
        if self.tabs.iter().any(|t| t.id == id) {
            self.active_id = Some(id);
            true
        } else {
            false
        }
    }

    pub fn set_pinned(&mut self, id: u64, pinned: bool) -> bool {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            t.pinned = pinned;
            true
        } else {
            false
        }
    }

    pub fn set_muted(&mut self, id: u64, muted: bool) -> bool {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            t.muted = muted;
            true
        } else {
            false
        }
    }

    pub fn set_zoom(&mut self, id: u64, percent: u16) -> Option<u16> {
        let t = self.tabs.iter_mut().find(|t| t.id == id)?;
        t.zoom_percent = clamp_zoom(percent);
        Some(t.zoom_percent)
    }

    pub fn zoom_in(&mut self, id: u64) -> Option<u16> {
        let cur = self.tabs.iter().find(|t| t.id == id)?.zoom_percent;
        self.set_zoom(id, cur.saturating_add(10))
    }

    pub fn zoom_out(&mut self, id: u64) -> Option<u16> {
        let cur = self.tabs.iter().find(|t| t.id == id)?.zoom_percent;
        self.set_zoom(id, cur.saturating_sub(10))
    }

    pub fn zoom_reset(&mut self, id: u64) -> Option<u16> {
        self.set_zoom(id, DEFAULT_ZOOM_PERCENT)
    }

    pub fn mark_crashed(&mut self, id: u64) -> bool {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            t.crashed = true;
            t.worker_pid = None;
            t.crash_count = t.crash_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn mark_recovered(&mut self, id: u64, new_pid: u32) -> bool {
        if let Some(t) = self.tabs.iter_mut().find(|t| t.id == id) {
            t.crashed = false;
            t.worker_pid = Some(new_pid);
            true
        } else {
            false
        }
    }

    pub fn reorder(&mut self, id: u64, new_index: usize) -> bool {
        let Some(pos) = self.tabs.iter().position(|t| t.id == id) else {
            return false;
        };
        let item = self.tabs.remove(pos);
        let dst = new_index.min(self.tabs.len());
        self.tabs.insert(dst, item);
        true
    }

    pub fn tabs(&self) -> &[TabEntry] {
        &self.tabs
    }

    pub fn active_tab(&self) -> Option<&TabEntry> {
        let aid = self.active_id?;
        self.tabs.iter().find(|t| t.id == aid)
    }

    /// Snapshot non-private tabs only (private/incognito tabs are NEVER persisted).
    pub fn snapshot_session(&self) -> SessionSnapshot {
        let tabs: Vec<TabEntry> = self
            .tabs
            .iter()
            .filter(|t| !t.private)
            .cloned()
            .map(|mut t| {
                t.worker_pid = None;
                t
            })
            .collect();
        let active_tab_id = self
            .active_id
            .filter(|aid| tabs.iter().any(|t| t.id == *aid))
            .or_else(|| tabs.first().map(|t| t.id));
        SessionSnapshot {
            version: 1,
            active_tab_id,
            tabs,
        }
    }

    pub fn restore_session(snap: &SessionSnapshot) -> Self {
        let mut mgr = Self::new();
        let mut max_id = 0u64;
        for t in &snap.tabs {
            if t.private {
                continue;
            }
            let mut restored = t.clone();
            restored.worker_pid = None;
            restored.crashed = false;
            restored.zoom_percent = clamp_zoom(restored.zoom_percent);
            if restored.id > max_id {
                max_id = restored.id;
            }
            mgr.tabs.push(restored);
        }
        mgr.next_id = max_id.saturating_add(1);
        mgr.active_id = snap
            .active_tab_id
            .filter(|aid| mgr.tabs.iter().any(|t| t.id == *aid))
            .or_else(|| mgr.tabs.first().map(|t| t.id));
        mgr
    }
}

// ============================================================================
// History (Bounded, Private-Mode Safe)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub visited_at_unix: u64,
}

#[derive(Debug, Clone)]
pub struct HistoryStore {
    cap: usize,
    next_id: u64,
    entries: VecDeque<HistoryEntry>,
}

impl HistoryStore {
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            next_id: 1,
            entries: VecDeque::new(),
        }
    }

    pub fn record(&mut self, url: &str, title: &str, visited_at_unix: u64, private_mode: bool) {
        if private_mode || url.trim().is_empty() || url == "about:blank" {
            return;
        }
        while self.entries.len() >= self.cap {
            self.entries.pop_front();
        }
        let id = self.next_id;
        self.next_id += 1;
        self.entries.push_back(HistoryEntry {
            id,
            url: url.to_string(),
            title: title.to_string(),
            visited_at_unix,
        });
    }

    pub fn search(&self, query: &str) -> Vec<&HistoryEntry> {
        let q = query.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .rev()
            .filter(|e| {
                q.is_empty()
                    || e.url.to_ascii_lowercase().contains(&q)
                    || e.title.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn delete(&mut self, id: u64) -> bool {
        if let Some(pos) = self.entries.iter().position(|e| e.id == id) {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ============================================================================
// Bookmarks (Folders, Search, JSON Export/Import)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookmarkEntry {
    pub id: u64,
    pub url: String,
    pub title: String,
    pub folder: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BookmarkStore {
    next_id: u64,
    items: Vec<BookmarkEntry>,
}

impl BookmarkStore {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            items: Vec::new(),
        }
    }

    pub fn add(&mut self, url: &str, title: &str, folder: &str) -> Result<u64, String> {
        let u = url.trim();
        if u.is_empty() || !(u.starts_with("https://") || u.starts_with("http://")) {
            return Err("bookmark: only http/https URLs allowed".into());
        }
        let id = self.next_id;
        self.next_id += 1;
        self.items.push(BookmarkEntry {
            id,
            url: u.to_string(),
            title: title.trim().to_string(),
            folder: if folder.trim().is_empty() {
                "Bookmarks Bar".into()
            } else {
                folder.trim().to_string()
            },
        });
        Ok(id)
    }

    pub fn remove(&mut self, id: u64) -> bool {
        let before = self.items.len();
        self.items.retain(|b| b.id != id);
        self.items.len() != before
    }

    pub fn search(&self, query: &str) -> Vec<&BookmarkEntry> {
        let q = query.trim().to_ascii_lowercase();
        self.items
            .iter()
            .filter(|b| {
                q.is_empty()
                    || b.title.to_ascii_lowercase().contains(&q)
                    || b.url.to_ascii_lowercase().contains(&q)
                    || b.folder.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn export_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("bookmark export failed: {e}"))
    }

    pub fn import_json(raw: &str) -> Result<Self, String> {
        if raw.len() > 2 * 1024 * 1024 {
            return Err("bookmark import exceeds 2 MiB cap".into());
        }
        let store: Self =
            serde_json::from_str(raw).map_err(|e| format!("bookmark import JSON invalid: {e}"))?;
        Ok(store)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

// ============================================================================
// Downloads Queue
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DownloadStatus {
    Queued,
    Downloading,
    Completed,
    Cancelled,
    Blocked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadItem {
    pub id: u64,
    pub filename: String,
    pub url: String,
    pub size_bytes: u64,
    pub status: DownloadStatus,
    pub resolved_path: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DownloadManager {
    next_id: u64,
    items: Vec<DownloadItem>,
}

impl DownloadManager {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            items: Vec::new(),
        }
    }

    pub fn enqueue(
        &mut self,
        url: &str,
        filename: &str,
        size_bytes: u64,
        dest_dir: &Path,
        policy: &DownloadPolicy,
    ) -> Result<u64, String> {
        let id = self.next_id;
        self.next_id += 1;
        match policy.validate_download(filename, size_bytes, dest_dir) {
            Ok(path) => {
                self.items.push(DownloadItem {
                    id,
                    filename: filename.to_string(),
                    url: url.to_string(),
                    size_bytes,
                    status: DownloadStatus::Queued,
                    resolved_path: Some(path.to_string_lossy().into_owned()),
                    reason: None,
                });
                Ok(id)
            }
            Err(reason) => {
                self.items.push(DownloadItem {
                    id,
                    filename: filename.to_string(),
                    url: url.to_string(),
                    size_bytes,
                    status: DownloadStatus::Blocked,
                    resolved_path: None,
                    reason: Some(reason.clone()),
                });
                Err(reason)
            }
        }
    }

    pub fn cancel(&mut self, id: u64) -> bool {
        if let Some(d) = self.items.iter_mut().find(|d| d.id == id) {
            if matches!(d.status, DownloadStatus::Queued | DownloadStatus::Downloading) {
                d.status = DownloadStatus::Cancelled;
                return true;
            }
        }
        false
    }

    pub fn items(&self) -> &[DownloadItem] {
        &self.items
    }
}

// ============================================================================
// Find-in-Page
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindMatch {
    pub byte_offset: usize,
    pub snippet: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindInPageResult {
    pub query: String,
    pub case_sensitive: bool,
    pub total: usize,
    pub active_index: Option<usize>,
    pub matches: Vec<FindMatch>,
}

pub fn find_in_page(
    text: &str,
    query: &str,
    case_sensitive: bool,
    active_index: Option<usize>,
    max_matches: usize,
) -> FindInPageResult {
    let cap = max_matches.max(1);
    if query.is_empty() {
        return FindInPageResult {
            query: String::new(),
            case_sensitive,
            total: 0,
            active_index: None,
            matches: Vec::new(),
        };
    }
    let hay = if case_sensitive {
        text.to_string()
    } else {
        text.to_lowercase()
    };
    let needle = if case_sensitive {
        query.to_string()
    } else {
        query.to_lowercase()
    };

    let mut matches = Vec::new();
    let mut start = 0usize;
    while start < hay.len() && matches.len() < cap {
        let Some(rel) = hay[start..].find(&needle) else {
            break;
        };
        let pos = start + rel;
        let snip_start = pos.saturating_sub(24);
        let snip_end = (pos + needle.len() + 24).min(hay.len());
        let snippet = safe_slice(&hay, snip_start, snip_end).to_string();
        matches.push(FindMatch {
            byte_offset: pos,
            snippet,
        });
        start = pos + needle.len().max(1);
    }

    let total = matches.len();
    let active = if total == 0 {
        None
    } else {
        Some(active_index.unwrap_or(0) % total)
    };
    FindInPageResult {
        query: query.to_string(),
        case_sensitive,
        total,
        active_index: active,
        matches,
    }
}

fn safe_slice(s: &str, mut start: usize, mut end: usize) -> &str {
    start = start.min(s.len());
    end = end.min(s.len());
    while start > 0 && !s.is_char_boundary(start) {
        start -= 1;
    }
    while end < s.len() && !s.is_char_boundary(end) {
        end += 1;
    }
    if start > end {
        ""
    } else {
        &s[start..end]
    }
}

// ============================================================================
// Keyboard Shortcuts
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShortcutAction {
    NewTab,
    CloseTab,
    NewPrivateWindow,
    FocusAddressBar,
    FindInPage,
    Reload,
    Back,
    Forward,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    History,
    BookmarkPage,
    Downloads,
    ToggleDevTools,
}

#[derive(Debug, Clone)]
pub struct ShortcutRegistry {
    bindings: HashMap<String, ShortcutAction>,
}

impl Default for ShortcutRegistry {
    fn default() -> Self {
        let mut r = Self {
            bindings: HashMap::new(),
        };
        let defaults = [
            ("Ctrl+T", ShortcutAction::NewTab),
            ("Ctrl+W", ShortcutAction::CloseTab),
            ("Ctrl+Shift+N", ShortcutAction::NewPrivateWindow),
            ("Ctrl+L", ShortcutAction::FocusAddressBar),
            ("Ctrl+F", ShortcutAction::FindInPage),
            ("Ctrl+R", ShortcutAction::Reload),
            ("Alt+Left", ShortcutAction::Back),
            ("Alt+Right", ShortcutAction::Forward),
            ("Ctrl+=", ShortcutAction::ZoomIn),
            ("Ctrl+-", ShortcutAction::ZoomOut),
            ("Ctrl+0", ShortcutAction::ZoomReset),
            ("Ctrl+H", ShortcutAction::History),
            ("Ctrl+D", ShortcutAction::BookmarkPage),
            ("Ctrl+J", ShortcutAction::Downloads),
            ("F12", ShortcutAction::ToggleDevTools),
        ];
        for (chord, act) in defaults {
            r.bindings.insert(chord.to_ascii_lowercase(), act);
        }
        r
    }
}

impl ShortcutRegistry {
    pub fn lookup(&self, chord: &str) -> Option<ShortcutAction> {
        self.bindings.get(&chord.trim().to_ascii_lowercase()).copied()
    }

    pub fn rebind(&mut self, chord: &str, action: ShortcutAction) -> Result<(), String> {
        let key = chord.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Err("shortcut: empty chord".into());
        }
        if let Some(existing) = self.bindings.get(&key) {
            if *existing != action {
                return Err(format!("shortcut: conflict on '{chord}' with {:?}", existing));
            }
        }
        self.bindings.insert(key, action);
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.bindings.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bindings.is_empty()
    }
}

// ============================================================================
// Multi-Profile & Private Mode
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub display_name: String,
    pub private_mode: bool,
    pub persist_to_disk: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ProfileManager {
    profiles: HashMap<String, ProfileMeta>,
}

impl ProfileManager {
    pub fn new() -> Self {
        let mut mgr = Self::default();
        let _ = mgr.create_profile("default", "Default", false);
        mgr
    }

    pub fn create_profile(
        &mut self,
        id: &str,
        display_name: &str,
        private_mode: bool,
    ) -> Result<ProfileMeta, String> {
        let clean = id.trim().to_ascii_lowercase();
        if clean.is_empty()
            || clean.len() > 64
            || !clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("profile: invalid ID (only [a-z0-9_-], max 64 chars)".into());
        }
        if self.profiles.contains_key(&clean) {
            return Err(format!("profile: '{clean}' already exists"));
        }
        let meta = ProfileMeta {
            id: clean.clone(),
            display_name: display_name.trim().to_string(),
            private_mode,
            persist_to_disk: !private_mode,
        };
        self.profiles.insert(clean, meta.clone());
        Ok(meta)
    }

    pub fn get(&self, id: &str) -> Option<&ProfileMeta> {
        self.profiles.get(&id.trim().to_ascii_lowercase())
    }

    pub fn list(&self) -> Vec<&ProfileMeta> {
        self.profiles.values().collect()
    }

    pub fn delete_profile(&mut self, id: &str) -> bool {
        let clean = id.trim().to_ascii_lowercase();
        if clean == "default" {
            return false;
        }
        self.profiles.remove(&clean).is_some()
    }
}

// ============================================================================
// DevTools Foundation (Bounded Ring Buffers)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsoleLogEntry {
    pub level: String,
    pub message: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkLogEntry {
    pub method: String,
    pub origin: String,
    pub status: u16,
    pub bytes: usize,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
pub struct DevToolsState {
    console_cap: usize,
    network_cap: usize,
    pub console: VecDeque<ConsoleLogEntry>,
    pub network: VecDeque<NetworkLogEntry>,
    pub js_errors: VecDeque<String>,
}

impl Default for DevToolsState {
    fn default() -> Self {
        Self::new(DEFAULT_CONSOLE_CAP, DEFAULT_NETWORK_CAP)
    }
}

impl DevToolsState {
    pub fn new(console_cap: usize, network_cap: usize) -> Self {
        Self {
            console_cap: console_cap.max(1),
            network_cap: network_cap.max(1),
            console: VecDeque::new(),
            network: VecDeque::new(),
            js_errors: VecDeque::new(),
        }
    }

    pub fn log_console(&mut self, level: &str, message: &str, timestamp_ms: u64) {
        while self.console.len() >= self.console_cap {
            self.console.pop_front();
        }
        let capped_msg: String = message.chars().take(2048).collect();
        self.console.push_back(ConsoleLogEntry {
            level: level.to_string(),
            message: capped_msg,
            timestamp_ms,
        });
    }

    pub fn log_network(&mut self, entry: NetworkLogEntry) {
        while self.network.len() >= self.network_cap {
            self.network.pop_front();
        }
        self.network.push_back(entry);
    }

    pub fn log_error(&mut self, msg: &str) {
        while self.js_errors.len() >= self.console_cap {
            self.js_errors.pop_front();
        }
        self.js_errors.push_back(msg.chars().take(2048).collect());
    }

    pub fn clear_and_shrink(&mut self) {
        self.console.clear();
        self.console.shrink_to_fit();
        self.network.clear();
        self.network.shrink_to_fit();
        self.js_errors.clear();
        self.js_errors.shrink_to_fit();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tabs_zoom_crash_and_session_restore_excludes_private() {
        let mut mgr = TabManager::new();
        let t1 = mgr.create_tab("https://example.com", false);
        let t2 = mgr.create_tab("https://secret.example", true);
        assert_eq!(mgr.zoom_in(t1), Some(110));
        assert_eq!(mgr.set_zoom(t1, 999), Some(500));
        assert_eq!(mgr.set_zoom(t1, 5), Some(25));
        assert!(mgr.mark_crashed(t1));
        assert!(mgr.mark_recovered(t1, 4242));

        let snap = mgr.snapshot_session();
        assert_eq!(snap.tabs.len(), 1);
        assert_eq!(snap.tabs[0].id, t1);
        assert!(snap.tabs.iter().all(|t| t.id != t2));

        let restored = TabManager::restore_session(&snap);
        assert_eq!(restored.tabs().len(), 1);
        assert_eq!(restored.active_tab().unwrap().id, t1);
    }

    #[test]
    fn history_respects_cap_and_private_mode() {
        let mut h = HistoryStore::new(3);
        h.record("https://a.example", "A", 1, false);
        h.record("https://b.example", "B", 2, true); // private ignored!
        h.record("https://c.example", "C", 3, false);
        h.record("https://d.example", "D", 4, false);
        h.record("https://e.example", "E", 5, false);
        assert_eq!(h.len(), 3);
        assert!(h.search("b.example").is_empty());
        assert!(h.search("e.example").len() == 1);
        h.clear();
        assert!(h.is_empty());
    }

    #[test]
    fn bookmarks_export_import_and_find_in_page() {
        let mut bm = BookmarkStore::new();
        assert!(bm.add("javascript:alert(1)", "bad", "").is_err());
        let _id = bm.add("https://rust-lang.org", "Rust", "Dev").unwrap();
        let json = bm.export_json().unwrap();
        let bm2 = BookmarkStore::import_json(&json).unwrap();
        assert_eq!(bm2.search("rust").len(), 1);

        let res = find_in_page("Hello Rust world, rust is fast!", "rust", false, Some(1), 10);
        assert_eq!(res.total, 2);
        assert_eq!(res.active_index, Some(1));
    }

    #[test]
    fn shortcuts_profiles_and_devtools_caps() {
        let mut sc = ShortcutRegistry::default();
        assert_eq!(sc.lookup("ctrl+t"), Some(ShortcutAction::NewTab));
        assert!(sc.rebind("Ctrl+T", ShortcutAction::CloseTab).is_err());

        let mut pm = ProfileManager::new();
        assert!(pm.create_profile("../evil", "Bad", false).is_err());
        let priv_p = pm.create_profile("incognito", "Private", true).unwrap();
        assert!(!priv_p.persist_to_disk);
        assert!(!pm.delete_profile("default"));

        let mut dt = DevToolsState::new(2, 2);
        for i in 0..5 {
            dt.log_console("info", &format!("msg-{i}"), i);
        }
        assert_eq!(dt.console.len(), 2);
        dt.clear_and_shrink();
        assert_eq!(dt.console.len(), 0);
    }
}
