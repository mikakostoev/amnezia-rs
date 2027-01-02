//! AmneziaRust menu bar app — thin GUI frontend (CLI-first architecture).
//!
//! Pure client of the root `utun-helper` over `/var/run/amneziars-helper.sock`.
//! No Network Extension, no SOCKS/system proxy, no embedded VPN engine:
//! profiles live in the macOS Keychain, non-secret preferences in
//! `~/Library/Application Support/AmneziaRust/prefs.json`, and all tunnel
//! work happens in the helper. All business logic lives in the shared
//! `amnezia_menubar` library (`service`/`install`/`helper` modules); this
//! file only renders menu state and forwards user actions to it.
//!
//! Any command-line argument switches to the canonical CLI:
//!   amnezia-menubar check /path/to/file.conf   (docs/CLI.md)
//! With no arguments the menu bar app launches.

use amnezia_menubar::helper::{self, HelperError, HelperStatus};
use amnezia_menubar::{install, prefs, service};
use block2::RcBlock;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, Sel};
use objc2::{define_class, msg_send, sel, DefinedClass, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSEvent, NSEventMask, NSMenu, NSMenuItem,
    NSStatusBar, NSStatusItem,
};
use objc2_foundation::{ns_string, MainThreadMarker, NSObjectProtocol, NSString, NSTimer};
use prefs::{Prefs, SplitPrefs};
use std::cell::RefCell;
use std::path::Path;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Arc;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

const ERR_NOT_INSTALLED: &str = "Helper not installed - use Install Helper (admin)...";
const MSG_NO_PROFILE: &str = "Import an Amnezia Premium .conf first";
const MSG_REIMPORT_ONCE: &str = "Re-import your .conf once (Keychain storage upgraded)";

enum HelperConn {
    Unknown,
    Unavailable,
    Error(String),
    Ok(HelperStatus),
}

struct Notice {
    text: String,
    expires_at: Option<Instant>,
}

struct State {
    prefs: Prefs,
    helper: HelperConn,
    connect_pending: bool,
    disconnect_pending: bool,
    install_running: bool,
    pending_connect_after_install: bool,
    notice: Option<Notice>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            prefs: Prefs::default(),
            helper: HelperConn::Unknown,
            connect_pending: false,
            disconnect_pending: false,
            install_running: false,
            pending_connect_after_install: false,
            notice: None,
        }
    }
}

impl State {
    fn clear_notice(&mut self) {
        self.notice = None;
    }

    fn set_error(&mut self, message: impl AsRef<str>) {
        self.notice = Some(Notice {
            text: format!("Error: {}", sanitize_message(message.as_ref())),
            expires_at: None,
        });
    }

    fn set_info(&mut self, message: impl AsRef<str>) {
        self.notice = Some(Notice {
            text: sanitize_message(message.as_ref()),
            expires_at: Some(Instant::now() + Duration::from_secs(4)),
        });
    }

    fn set_info_sticky(&mut self, message: impl AsRef<str>) {
        self.notice = Some(Notice {
            text: sanitize_message(message.as_ref()),
            expires_at: None,
        });
    }

    fn prune_notice(&mut self) {
        if let Some(notice) = &self.notice {
            if let Some(until) = notice.expires_at {
                if Instant::now() >= until {
                    self.notice = None;
                }
            }
        }
    }
}

/// Ordered control operations executed by the single control worker thread.
/// Serializing them guarantees helper requests arrive in UI click order.
enum ControlCmd {
    Connect {
        name: String,
        split: SplitPrefs,
        gen: u64,
    },
    Disconnect {
        gen: u64,
    },
    Install,
    WaitAndConnect {
        name: String,
        split: SplitPrefs,
        gen: u64,
    },
}

enum Event {
    Poll {
        gen: u64,
        result: Result<HelperStatus, HelperError>,
    },
    ConnectDone {
        gen: u64,
        result: Result<(), HelperError>,
    },
    DisconnectDone {
        gen: u64,
        result: Result<(), HelperError>,
    },
    InstallDone(Result<(), String>),
}

#[derive(Default)]
struct Ivars {
    state: RefCell<State>,
    bar_item: RefCell<Option<RetainedBarItem>>,
    status_item: RefCell<Option<RetainedItem>>,
    toggle_item: RefCell<Option<RetainedItem>>,
    profiles_menu: RefCell<Option<Retained<NSMenu>>>,
    profile_items: RefCell<Vec<RetainedItem>>,
    remove_profile_item: RefCell<Option<RetainedItem>>,
    split_full: RefCell<Option<RetainedItem>>,
    split_custom: RefCell<Option<RetainedItem>>,
    split_exclude: RefCell<Option<RetainedItem>>,
    tx: RefCell<Option<Sender<Event>>>,
    rx: RefCell<Option<Receiver<Event>>>,
    stop: Arc<AtomicBool>,
    poll_wake: Arc<(Mutex<bool>, Condvar)>,
    /// Monotonic generation of user actions and applied results. Worker and
    /// poller events carry the generation they were produced for; anything
    /// stale (superseded by a newer click) is dropped instead of overwriting
    /// fresher UI state.
    version: Arc<AtomicU64>,
    event_monitor: RefCell<Option<Retained<AnyObject>>>,
    /// Last titles pushed to AppKit so periodic refreshes skip redundant
    /// string allocations and redraws while nothing changed.
    last_icon: RefCell<String>,
    last_line: RefCell<String>,
    last_toggle: RefCell<String>,
    last_full: RefCell<Option<bool>>,
    last_custom: RefCell<Option<bool>>,
    last_exclude: RefCell<Option<bool>>,
    last_can_remove: RefCell<Option<bool>>,
    last_selected_idx: RefCell<Option<i64>>,
    ctrl_tx: RefCell<Option<Sender<ControlCmd>>>,
    timer: RefCell<Option<Retained<NSTimer>>>,
}

type RetainedItem = Retained<NSMenuItem>;
type RetainedBarItem = Retained<NSStatusItem>;

define_class!(
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = Ivars]
    struct Controller;

    unsafe impl NSObjectProtocol for Controller {}

    impl Controller {
        #[unsafe(method(importAction:))]
        fn import_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                let changed = {
                    let mut state = self.ivars().state.borrow_mut();
                    do_import(&mut state)
                };
                if changed {
                    self.rebuild_profiles_menu();
                }
            });
        }

        #[unsafe(method(toggleAction:))]
        fn toggle_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                let active = {
                    let state = self.ivars().state.borrow();
                    is_tunnel_active(&state)
                };
                if active {
                    self.start_disconnect();
                } else {
                    self.start_connect();
                }
            });
        }

        #[unsafe(method(profileAction:))]
        fn profile_action(&self, sender: Option<&AnyObject>) {
            let idx = sender
                .and_then(|obj| obj.downcast_ref::<NSMenuItem>())
                .map(|item| item.tag() as usize);
            self.run(|| {
                let Some(idx) = idx else {
                    return;
                };
                let mut state = self.ivars().state.borrow_mut();
                let Some(name) = state.prefs.profiles.get(idx).cloned() else {
                    return;
                };
                if is_tunnel_active(&state) {
                    state.set_info("Disconnect first to switch profile");
                    return;
                }
                state.clear_notice();
                let result = service::select_profile(&mut state.prefs, &name)
                    .and_then(|()| service::save_prefs(&state.prefs));
                if let Err(e) = result {
                    state.set_error(e.message);
                }
            });
        }

        #[unsafe(method(removeProfileAction:))]
        fn remove_profile_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                let changed = {
                    let mut state = self.ivars().state.borrow_mut();
                    do_remove_current(&mut state)
                };
                if changed {
                    self.rebuild_profiles_menu();
                }
            });
        }

        #[unsafe(method(splitFullAction:))]
        fn split_full_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                let mut state = self.ivars().state.borrow_mut();
                let active = is_tunnel_active(&state);
                state.clear_notice();
                let result = service::set_split(&mut state.prefs, SplitPrefs::Full)
                    .and_then(|()| service::save_prefs(&state.prefs));
                match result {
                    Ok(()) => {
                        if active {
                            state.set_info("Reconnect to apply split settings");
                        }
                    }
                    Err(e) => state.set_error(e.message),
                }
            });
        }

        #[unsafe(method(splitExcludeAction:))]
        fn split_exclude_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                let Some(path) = rfd::FileDialog::new()
                    .add_filter("Address/domain list (.txt)", &["txt"])
                    .set_title("Exclude list file - one IP/CIDR or domain per line")
                    .pick_file()
                else {
                    return;
                };
                match service::read_split_file_exclude(&path) {
                    Ok(split) => {
                        let mut state = self.ivars().state.borrow_mut();
                        let active = is_tunnel_active(&state);
                        state.clear_notice();
                        let result = service::set_split(&mut state.prefs, split)
                            .and_then(|()| service::save_prefs(&state.prefs));
                        match result {
                            Ok(()) => {
                                if active {
                                    state.set_info("Reconnect to apply split settings");
                                }
                            }
                            Err(e) => state.set_error(e.message),
                        }
                    }
                    Err(e) => {
                        let mut state = self.ivars().state.borrow_mut();
                        state.set_error(e.message);
                    }
                }
            });
        }

        #[unsafe(method(splitCustomAction:))]
        fn split_custom_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                let Some(path) = rfd::FileDialog::new()
                    .add_filter("Address/domain list (.txt)", &["txt"])
                    .set_title("List file - one IP/CIDR or domain per line")
                    .pick_file()
                else {
                    return;
                };
                match service::read_split_file(&path) {
                    Ok(split) => {
                        let mut state = self.ivars().state.borrow_mut();
                        let active = is_tunnel_active(&state);
                        state.clear_notice();
                        let result = service::set_split(&mut state.prefs, split)
                            .and_then(|()| service::save_prefs(&state.prefs));
                        match result {
                            Ok(()) => {
                                if active {
                                    state.set_info("Reconnect to apply split settings");
                                }
                            }
                            Err(e) => state.set_error(e.message),
                        }
                    }
                    Err(e) => {
                        let mut state = self.ivars().state.borrow_mut();
                        state.set_error(e.message);
                    }
                }
            });
        }

        #[unsafe(method(installHelperAction:))]
        fn install_helper_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                {
                    let mut state = self.ivars().state.borrow_mut();
                    if state.install_running {
                        state.set_info("Installing helper is already in progress");
                        return;
                    }
                    state.install_running = true;
                    state.pending_connect_after_install = false;
                    state.set_info_sticky("Installing helper... (enter your Mac password)");
                }
                let Some(ctrl) = self.ivars().ctrl_tx.borrow().clone() else {
                    let mut state = self.ivars().state.borrow_mut();
                    state.install_running = false;
                    state.set_error("internal error: worker channel unavailable");
                    return;
                };
                let _ = ctrl.send(ControlCmd::Install);
            });
        }

        #[unsafe(method(quitAction:))]
        fn quit_action(&self, _sender: Option<&AnyObject>) {
            let active = {
                let state = self.ivars().state.borrow();
                is_tunnel_active(&state)
            };
            if active {
                // Background disconnect (H5/H11): never block the UI on
                // the helper's slow path; the daemon finishes cleanup
                // independently even if this process exits first.
                std::thread::spawn(|| {
                    let _ = helper::disconnect();
                });
            }
            self.ivars().stop.store(true, Ordering::Relaxed);
            self.ivars().poll_wake.1.notify_all();
            NSApplication::sharedApplication(self.mtm()).terminate(None);
        }

        #[unsafe(method(timerTick:))]
        fn timer_tick(&self, _sender: Option<&AnyObject>) {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.drain_events();
                self.refresh_ui();
            }));
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.schedule_next_tick();
            }));
        }

        /// Worker completion nudge: wakes the UI immediately when an action
        /// finishes instead of waiting for the next 0.5 s timer tick.
        #[unsafe(method(nudgeMain:))]
        fn nudge_main(&self, _sender: Option<&AnyObject>) {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.drain_events();
                self.refresh_ui();
            }));
        }
    }
);

impl Controller {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(Ivars::default());
        // SAFETY: NSObject::init.
        unsafe { msg_send![super(this), init] }
    }

    fn run(&self, f: impl FnOnce()) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        self.refresh_ui();
    }

    /// Bumps the generation so events from superseded actions / in-flight
    /// polls are ignored, and wakes the poller for an immediate fresh probe.
    fn begin_action(&self) -> u64 {
        let gen = self.ivars().version.fetch_add(1, Ordering::SeqCst) + 1;
        self.wake_poller();
        gen
    }

    fn wake_poller(&self) {
        let (lock, cond) = &*self.ivars().poll_wake;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
        cond.notify_all();
    }

    fn worker_addr(&self) -> usize {
        self as *const Controller as usize
    }

    /// One-shot adaptive UI timer: 0.5 s while connected/pending/transient
    /// notice, 2 s disconnected, 5 s when the helper is absent. Eliminates the
    /// permanent 2 Hz main-thread wakeups while idle.
    fn schedule_next_tick(&self) {
        let interval = {
            let mut state = self.ivars().state.borrow_mut();
            state.prune_notice();
            ui_interval(&state)
        };
        let any_self: &AnyObject = self;
        // SAFETY: standard scheduled one-shot timer targeting self.
        let timer = unsafe {
            NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                interval.as_secs_f64(),
                any_self,
                sel!(timerTick:),
                None,
                false,
            )
        };
        if let Some(old) = self.ivars().timer.borrow_mut().replace(timer) {
            old.invalidate();
        }
    }

    fn start_connect(&self) {
        let (name, split) = {
            let mut state = self.ivars().state.borrow_mut();
            let Some(name) = state.prefs.selected.clone() else {
                state.set_info(MSG_NO_PROFILE);
                return;
            };
            state.clear_notice();
            state.connect_pending = true;
            state.disconnect_pending = false;
            (name, state.prefs.split.clone())
        };
        let gen = self.begin_action();
        let Some(ctrl) = self.ivars().ctrl_tx.borrow().clone() else {
            let mut state = self.ivars().state.borrow_mut();
            state.connect_pending = false;
            state.set_error("internal error: worker channel unavailable");
            return;
        };
        let _ = ctrl.send(ControlCmd::Connect { name, split, gen });
    }

    fn start_disconnect(&self) {
        {
            let mut state = self.ivars().state.borrow_mut();
            state.clear_notice();
            state.disconnect_pending = true;
            state.connect_pending = false;
        }
        let gen = self.begin_action();
        let Some(ctrl) = self.ivars().ctrl_tx.borrow().clone() else {
            let mut state = self.ivars().state.borrow_mut();
            state.disconnect_pending = false;
            state.set_error("internal error: worker channel unavailable");
            return;
        };
        let _ = ctrl.send(ControlCmd::Disconnect { gen });
    }

    fn drain_events(&self) {
        loop {
            let event = {
                let rx = self.ivars().rx.borrow();
                match rx.as_ref().and_then(|r| r.try_recv().ok()) {
                    Some(e) => e,
                    None => break,
                }
            };
            match event {
                Event::Poll { gen, result } => {
                    if !event_is_current(gen, self.ivars().version.load(Ordering::SeqCst)) {
                        continue;
                    }
                    let mut state = self.ivars().state.borrow_mut();
                    match result {
                        Ok(status) => state.helper = HelperConn::Ok(status),
                        Err(HelperError::Unavailable) => state.helper = HelperConn::Unavailable,
                        Err(HelperError::Other(msg)) => {
                            state.helper = HelperConn::Error(sanitize_message(&msg))
                        }
                    }
                }
                Event::ConnectDone { gen, result } => {
                    if !event_is_current(gen, self.ivars().version.load(Ordering::SeqCst)) {
                        continue;
                    }
                    // Mark the result as applied so any poll that started
                    // before this completion cannot roll the UI back.
                    self.ivars().version.fetch_add(1, Ordering::SeqCst);
                    let mut install_now = false;
                    {
                        let mut state = self.ivars().state.borrow_mut();
                        match result {
                            Ok(()) => {
                                state.connect_pending = false;
                                state.disconnect_pending = false;
                                state.clear_notice();
                                state.helper = HelperConn::Ok(HelperStatus {
                                    state: "connected".to_string(),
                                    rx_bytes: 0,
                                    tx_bytes: 0,
                                    handshake_age_s: -1,
                                    ..HelperStatus::disconnected()
                                });
                            }
                            Err(HelperError::Unavailable) => {
                                state.connect_pending = false;
                                state.disconnect_pending = false;
                                state.helper = HelperConn::Unavailable;
                                if !state.install_running {
                                    if helper::helper_is_installed() {
                                        // Installed but not answering (restarting
                                        // or stale socket): never prompt for an
                                        // admin reinstall here; the poller
                                        // reconciles once the daemon is back.
                                        state.set_error("Helper is not responding - retrying...");
                                    } else {
                                        // First Connect on a fresh Mac: offer the one-time
                                        // admin install right away, then connect automatically.
                                        state.install_running = true;
                                        state.pending_connect_after_install = true;
                                        state.connect_pending = true;
                                        state.set_info_sticky(
                                            "Helper not installed - installing... (enter your Mac password)",
                                        );
                                        install_now = true;
                                    }
                                }
                            }
                            Err(HelperError::Other(msg)) => {
                                state.connect_pending = false;
                                state.disconnect_pending = false;
                                state.set_error(msg);
                            }
                        }
                    }
                    if install_now {
                        if let Some(ctrl) = self.ivars().ctrl_tx.borrow().clone() {
                            let _ = ctrl.send(ControlCmd::Install);
                        }
                    }
                    self.wake_poller();
                }
                Event::DisconnectDone { gen, result } => {
                    if !event_is_current(gen, self.ivars().version.load(Ordering::SeqCst)) {
                        continue;
                    }
                    self.ivars().version.fetch_add(1, Ordering::SeqCst);
                    {
                        let mut state = self.ivars().state.borrow_mut();
                        match result {
                            Ok(()) => {
                                state.connect_pending = false;
                                state.disconnect_pending = false;
                                state.clear_notice();
                                state.helper = HelperConn::Ok(HelperStatus::disconnected());
                            }
                            Err(HelperError::Unavailable) => {
                                state.connect_pending = false;
                                state.disconnect_pending = false;
                                state.helper = HelperConn::Unavailable;
                            }
                            Err(HelperError::Other(msg)) => {
                                state.connect_pending = false;
                                state.disconnect_pending = false;
                                state.set_error(msg);
                            }
                        }
                    }
                    self.wake_poller();
                }
                Event::InstallDone(Ok(())) => {
                    self.ivars().version.fetch_add(1, Ordering::SeqCst);
                    let (pending_connect, ctrl) = {
                        let mut state = self.ivars().state.borrow_mut();
                        state.install_running = false;
                        let pending = std::mem::take(&mut state.pending_connect_after_install);
                        let ctrl = self.ivars().ctrl_tx.borrow().clone();
                        (pending, ctrl)
                    };
                    let gen = self.ivars().version.fetch_add(1, Ordering::SeqCst) + 1;
                    if let Some(ctrl) = ctrl {
                        if pending_connect {
                            let (selected, split) = {
                                let mut state = self.ivars().state.borrow_mut();
                                let selected = state.prefs.selected.clone();
                                let split = state.prefs.split.clone();
                                if selected.is_some() {
                                    state.clear_notice();
                                    state.set_info_sticky("Starting helper...");
                                } else {
                                    state.connect_pending = false;
                                    state.set_info("Helper installed");
                                }
                                (selected, split)
                            };
                            if let Some(name) = selected {
                                // Wait for the LaunchDaemon socket, then run
                                // the original Connect on the ordered worker.
                                let _ = ctrl.send(ControlCmd::WaitAndConnect { name, split, gen });
                            } else {
                                self.wake_poller();
                            }
                        } else {
                            {
                                let mut state = self.ivars().state.borrow_mut();
                                state.set_info("Helper installed");
                            }
                            self.wake_poller();
                        }
                    }
                    self.wake_poller();
                }
                Event::InstallDone(Err(msg)) => {
                    self.ivars().version.fetch_add(1, Ordering::SeqCst);
                    let mut state = self.ivars().state.borrow_mut();
                    state.install_running = false;
                    state.connect_pending = false;
                    state.disconnect_pending = false;
                    state.pending_connect_after_install = false;
                    state.helper = HelperConn::Unavailable;
                    state.set_error(msg);
                    drop(state);
                    self.wake_poller();
                }
            }
        }
    }

    fn rebuild_profiles_menu(&self) {
        let Some(menu) = self.ivars().profiles_menu.borrow().clone() else {
            return;
        };
        let mtm = self.mtm();
        let profiles = self.ivars().state.borrow().prefs.profiles.clone();
        let any_controller: &AnyObject = self;

        menu.removeAllItems();
        let mut items = Vec::with_capacity(profiles.len());
        for (idx, name) in profiles.iter().enumerate() {
            let item = make_item(mtm, name, Some(sel!(profileAction:)));
            item.setTag(idx as isize);
            unsafe {
                item.setTarget(Some(any_controller));
            }
            menu.addItem(&item);
            items.push(item);
        }
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        let remove_item = make_item(
            mtm,
            "Remove Current Profile",
            Some(sel!(removeProfileAction:)),
        );
        unsafe {
            remove_item.setTarget(Some(any_controller));
        }
        menu.addItem(&remove_item);

        self.ivars().profile_items.replace(items);
        self.ivars().remove_profile_item.replace(Some(remove_item));
    }

    fn refresh_ui(&self) {
        let (icon, line, toggle_title, full_on, custom_on, exclude_on, selected_idx, can_remove) = {
            let mut state = self.ivars().state.borrow_mut();
            state.prune_notice();
            let icon = icon_for(&state);
            let line = status_line(&state);
            let toggle_title = if is_tunnel_active(&state) {
                "Disconnect"
            } else {
                "Connect"
            };
            let (full_on, custom_on, exclude_on) = match &state.prefs.split {
                SplitPrefs::Full => (true, false, false),
                SplitPrefs::Custom { .. } => (false, true, false),
                SplitPrefs::Exclude { .. } => (false, false, true),
            };
            let selected_idx = state
                .prefs
                .selected
                .as_ref()
                .and_then(|sel| state.prefs.profiles.iter().position(|p| p == sel));
            (
                icon,
                line,
                toggle_title,
                full_on,
                custom_on,
                exclude_on,
                selected_idx,
                state.prefs.selected.is_some(),
            )
        };

        let ivars = self.ivars();
        if let Some(bar) = ivars.bar_item.borrow().as_ref() {
            if let Some(button) = bar.button(self.mtm()) {
                let mut last = ivars.last_icon.borrow_mut();
                if *last != icon {
                    button.setTitle(&NSString::from_str(icon));
                    *last = icon.to_string();
                }
            }
        }
        if let Some(item) = ivars.status_item.borrow().as_ref() {
            let mut last = ivars.last_line.borrow_mut();
            if *last != line {
                item.setTitle(&NSString::from_str(&line));
                *last = line;
            }
        }
        if let Some(item) = ivars.toggle_item.borrow().as_ref() {
            let mut last = ivars.last_toggle.borrow_mut();
            if *last != toggle_title {
                item.setTitle(&NSString::from_str(toggle_title));
                *last = toggle_title.to_string();
            }
        }
        if *ivars.last_full.borrow() != Some(full_on) {
            if let Some(item) = ivars.split_full.borrow().as_ref() {
                item.setState(if full_on { 1 } else { 0 });
            }
            ivars.last_full.replace(Some(full_on));
        }
        if *ivars.last_custom.borrow() != Some(custom_on) {
            if let Some(item) = ivars.split_custom.borrow().as_ref() {
                item.setState(if custom_on { 1 } else { 0 });
            }
            ivars.last_custom.replace(Some(custom_on));
        }
        if *ivars.last_exclude.borrow() != Some(exclude_on) {
            if let Some(item) = ivars.split_exclude.borrow().as_ref() {
                item.setState(if exclude_on { 1 } else { 0 });
            }
            ivars.last_exclude.replace(Some(exclude_on));
        }
        if *ivars.last_can_remove.borrow() != Some(can_remove) {
            if let Some(item) = ivars.remove_profile_item.borrow().as_ref() {
                item.setEnabled(can_remove);
            }
            ivars.last_can_remove.replace(Some(can_remove));
        }
        let selected_key = selected_idx.map(|i| i as i64).unwrap_or(-1);
        if *ivars.last_selected_idx.borrow() != Some(selected_key) {
            let profile_items = ivars.profile_items.borrow();
            for (idx, item) in profile_items.iter().enumerate() {
                item.setState(if Some(idx) == selected_idx { 1 } else { 0 });
            }
            ivars.last_selected_idx.replace(Some(selected_key));
        }
    }
}

/// Asks the main thread to drain events right away after a worker finishes.
/// `addr` is the live Controller pointer (it outlives the app loop).
fn nudge_main_thread(controller_addr: usize) {
    if controller_addr == 0 {
        return;
    }
    let obj = controller_addr as *mut AnyObject;
    if obj.is_null() {
        return;
    }
    // SAFETY: NSObject responds to performSelectorOnMainThread on the main
    // run loop; the selector `nudgeMain:` is defined on Controller.
    unsafe {
        let _: () = msg_send![
            obj,
            performSelectorOnMainThread: sel!(nudgeMain:),
            withObject: std::ptr::null::<AnyObject>(),
            waitUntilDone: false
        ];
    }
}

fn make_item(mtm: MainThreadMarker, title: &str, action: Option<Sel>) -> RetainedItem {
    // SAFETY: standard NSMenuItem allocation/init.
    unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(title),
            action,
            ns_string!(""),
        )
    }
}

fn sanitize_text(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(240)
        .collect::<String>()
        .trim()
        .to_string()
}

fn sanitize_message(input: &str) -> String {
    let clean = sanitize_text(input);
    if clean.is_empty() {
        "unknown error".to_string()
    } else {
        clean
    }
}

/// Only events produced for the latest action generation (or the latest
/// applied state) may touch the UI; older ones are stale.
fn event_is_current(gen: u64, current: u64) -> bool {
    gen == current
}

fn is_tunnel_active(state: &State) -> bool {
    if state.disconnect_pending {
        return false;
    }
    if state.connect_pending {
        return true;
    }
    matches!(
        &state.helper,
        HelperConn::Ok(status) if status.state == "connected" || status.state == "connecting"
    )
}

fn split_label(split: &SplitPrefs) -> String {
    match split {
        SplitPrefs::Full => "full tunnel".to_string(),
        SplitPrefs::Custom { cidrs, domains } => {
            format!(
                "my addresses/domains only ({})",
                cidrs.len() + domains.len()
            )
        }
        SplitPrefs::Exclude { cidrs, domains } => {
            format!(
                "full tunnel except my addresses/domains ({})",
                cidrs.len() + domains.len()
            )
        }
    }
}

fn status_line(state: &State) -> String {
    if let Some(notice) = &state.notice {
        return notice.text.clone();
    }
    if state.disconnect_pending {
        return "Disconnecting...".to_string();
    }
    let selected = state.prefs.selected.as_ref();
    if state.connect_pending {
        if let Some(name) = selected {
            return format!("Connecting to {}...", name);
        }
    }
    match &state.helper {
        HelperConn::Unknown => match selected {
            None => MSG_NO_PROFILE.to_string(),
            Some(_) => "Checking helper...".to_string(),
        },
        HelperConn::Unavailable => match selected {
            None => MSG_NO_PROFILE.to_string(),
            Some(_) => ERR_NOT_INSTALLED.to_string(),
        },
        HelperConn::Error(msg) => match selected {
            None => MSG_NO_PROFILE.to_string(),
            Some(_) => format!("Error: {}", sanitize_message(msg)),
        },
        HelperConn::Ok(status) => {
            let Some(name) = selected else {
                return MSG_NO_PROFILE.to_string();
            };
            let split = split_label(&state.prefs.split);
            if status.state == "connected" && status.handshake_age_s >= 0 {
                format!(
                    "Connected: {} | in {} | out {} | {}",
                    name,
                    human(status.rx_bytes),
                    human(status.tx_bytes),
                    split
                )
            } else if state.connect_pending
                || status.state == "connecting"
                || (status.state == "connected" && status.handshake_age_s < 0)
            {
                format!("Connecting to {}...", name)
            } else {
                format!("Profile: {} - ready | {}", name, split)
            }
        }
    }
}

fn icon_for(state: &State) -> &'static str {
    // Optimistic feedback: pending flags win over the last helper snapshot so
    // every click (and rapid toggle) shows its result immediately.
    if state.disconnect_pending {
        return "○ AWG";
    }
    if state.connect_pending {
        return "◐ AWG";
    }
    if let (HelperConn::Ok(status), Some(_)) = (&state.helper, &state.prefs.selected) {
        if status.state == "connected" && status.handshake_age_s >= 0 {
            return "● AWG";
        }
        if status.state == "connecting"
            || (status.state == "connected" && status.handshake_age_s < 0)
        {
            return "◐ AWG";
        }
        return "○ AWG";
    }
    "○ AWG"
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut idx = 0;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[idx])
    }
}

fn do_import(state: &mut State) -> bool {
    if is_tunnel_active(state) {
        state.set_info("Disconnect first to import a profile");
        return false;
    }
    let Some(path) = rfd::FileDialog::new()
        .add_filter("Amnezia config (.conf)", &["conf"])
        .set_title("Choose an Amnezia Premium .conf file")
        .pick_file()
    else {
        return false;
    };
    let (name, mut text) = match service::read_config_file(&path) {
        Ok(value) => value,
        Err(e) => {
            state.set_error(e.message);
            return false;
        }
    };
    if is_tunnel_active(state) {
        utun_proto::wipe_string(&mut text);
        state.set_info("Disconnect first to import a profile");
        return false;
    }
    let imported = service::import_profile(&mut state.prefs, &name, &text, true);
    utun_proto::wipe_string(&mut text);
    match imported {
        Ok(()) => {
            state.clear_notice();
            if let Err(e) = service::save_prefs(&state.prefs) {
                state.set_error(e.message);
            }
            true
        }
        Err(e) => {
            state.set_error(e.message);
            false
        }
    }
}

fn do_remove_current(state: &mut State) -> bool {
    let Some(name) = state.prefs.selected.clone() else {
        state.set_info("No profile selected");
        return false;
    };
    if is_tunnel_active(state) {
        state.set_info("Disconnect first to remove profile");
        return false;
    }
    match service::remove_profile(&mut state.prefs, &name) {
        Ok(()) => {
            state.clear_notice();
            if let Err(e) = service::save_prefs(&state.prefs) {
                state.set_error(e.message);
            }
            true
        }
        Err(e) => {
            state.set_error(e.message);
            false
        }
    }
}

fn connect_worker(name: &str, split: &SplitPrefs) -> Result<(), HelperError> {
    // CLI-first: the GUI worker is a thin adapter over the shared service
    // (the `amnezia connect` command runs the same code path).
    service::connect_profile(
        name,
        split,
        Path::new(helper::SOCKET_PATH),
        helper::SLOW_TIMEOUT,
    )
    .map(|_| ())
    .map_err(HelperError::from)
}

/// Adaptive poll cadence (H5): fast while a tunnel is up/connecting,
/// slow when disconnected, slowest when the helper is absent. The 5 s
/// ceiling stays under the helper's 15 s idle read timeout, so the
/// poller's persistent connection is not reaped between polls.
fn poll_interval(result: &Result<HelperStatus, HelperError>) -> Duration {
    match result {
        Ok(status) if status.state == "connected" || status.state == "connecting" => {
            Duration::from_millis(500)
        }
        Ok(_) => Duration::from_secs(2),
        Err(HelperError::Unavailable) => Duration::from_secs(5),
        Err(HelperError::Other(_)) => Duration::from_secs(2),
    }
}

/// Adaptive UI timer cadence: responsive while connected/pending/notice is
/// visible, slower when idle disconnected/helper absent.
fn ui_interval(state: &State) -> Duration {
    if state.connect_pending || state.disconnect_pending || state.install_running {
        return Duration::from_millis(500);
    }
    if let Some(notice) = &state.notice {
        if notice.expires_at.is_some() {
            return Duration::from_millis(500);
        }
    }
    match &state.helper {
        HelperConn::Ok(status) if status.state == "connected" || status.state == "connecting" => {
            Duration::from_millis(500)
        }
        HelperConn::Unavailable => Duration::from_secs(5),
        HelperConn::Unknown | HelperConn::Ok(_) | HelperConn::Error(_) => Duration::from_secs(2),
    }
}

fn main() {
    // CLI-first: any argument delegates to the canonical CLI entry point
    // (a bare `<file.conf>` argument remains the legacy `check` form).
    let args: Vec<String> = std::env::args().skip(1).collect();
    if !args.is_empty() {
        std::process::exit(amnezia_menubar::cli::run(args));
    }

    let mtm = MainThreadMarker::new().expect("main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

    let (initial_prefs, prefs_migrated) = prefs::load_prefs_with_status();

    let controller = Controller::new(mtm);
    controller.ivars().state.replace(State {
        prefs: initial_prefs,
        helper: HelperConn::Unknown,
        connect_pending: false,
        disconnect_pending: false,
        install_running: false,
        pending_connect_after_install: false,
        notice: None,
    });
    if prefs_migrated {
        controller
            .ivars()
            .state
            .borrow_mut()
            .set_info_sticky(MSG_REIMPORT_ONCE);
    }

    let (tx, rx) = mpsc::channel::<Event>();
    controller.ivars().tx.replace(Some(tx.clone()));
    controller.ivars().rx.replace(Some(rx));

    // Single ordered control worker: connect/disconnect/install requests are
    // executed sequentially on one persistent IPC connection, so rapid clicks
    // reach the helper in UI order instead of racing across threads.
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<ControlCmd>();
    controller.ivars().ctrl_tx.replace(Some(ctrl_tx));
    let worker_addr = controller.worker_addr();
    let worker_tx = tx.clone();
    std::thread::spawn(move || {
        for cmd in ctrl_rx {
            match cmd {
                ControlCmd::Connect { name, split, gen } => {
                    let result = connect_worker(&name, &split);
                    let _ = worker_tx.send(Event::ConnectDone { gen, result });
                    nudge_main_thread(worker_addr);
                }
                ControlCmd::Disconnect { gen } => {
                    let result = helper::disconnect();
                    let _ = worker_tx.send(Event::DisconnectDone { gen, result });
                    nudge_main_thread(worker_addr);
                }
                ControlCmd::Install => {
                    let result = install::run_admin_install();
                    let _ = worker_tx.send(Event::InstallDone(result));
                    nudge_main_thread(worker_addr);
                }
                ControlCmd::WaitAndConnect { name, split, gen } => {
                    // Wait briefly for launchd to create the socket, then run
                    // the original Connect request.
                    let mut ready = false;
                    for _ in 0..50 {
                        if helper::ping().is_ok() {
                            ready = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    let result = if ready {
                        connect_worker(&name, &split)
                    } else {
                        Err(HelperError::Other(
                            "Helper installed but not responding - check /var/log/amneziars-helper.log"
                                .to_string(),
                        ))
                    };
                    let _ = worker_tx.send(Event::ConnectDone { gen, result });
                    nudge_main_thread(worker_addr);
                }
            }
        }
    });

    let any_controller: &AnyObject = &controller;

    // --- Menu ---
    let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), ns_string!("AmneziaRust"));

    let status_item = make_item(mtm, MSG_NO_PROFILE, None);
    status_item.setEnabled(false);

    let import_item = make_item(mtm, "Import .conf...", Some(sel!(importAction:)));
    unsafe {
        import_item.setTarget(Some(any_controller));
    }

    let profiles_menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), ns_string!("Profiles"));
    let profiles_item = make_item(mtm, "Profiles", None);
    profiles_item.setSubmenu(Some(&profiles_menu));

    let toggle_item = make_item(mtm, "Connect", Some(sel!(toggleAction:)));
    unsafe {
        toggle_item.setTarget(Some(any_controller));
    }

    let split_full = make_item(
        mtm,
        "Full tunnel (from config)",
        Some(sel!(splitFullAction:)),
    );
    unsafe {
        split_full.setTarget(Some(any_controller));
    }
    let split_custom = make_item(
        mtm,
        "Only my addresses/domains (from file)...",
        Some(sel!(splitCustomAction:)),
    );
    unsafe {
        split_custom.setTarget(Some(any_controller));
    }
    let split_exclude = make_item(
        mtm,
        "Exclude my addresses/domains (from file)...",
        Some(sel!(splitExcludeAction:)),
    );
    unsafe {
        split_exclude.setTarget(Some(any_controller));
    }
    let split_submenu = NSMenu::initWithTitle(NSMenu::alloc(mtm), ns_string!("Split tunneling"));
    split_submenu.addItem(&split_full);
    split_submenu.addItem(&split_custom);
    split_submenu.addItem(&split_exclude);
    let split_item = make_item(mtm, "Split tunneling", None);
    split_item.setSubmenu(Some(&split_submenu));

    let install_item = make_item(
        mtm,
        "Install Helper (admin)...",
        Some(sel!(installHelperAction:)),
    );
    unsafe {
        install_item.setTarget(Some(any_controller));
    }
    let quit_item = make_item(mtm, "Quit", Some(sel!(quitAction:)));
    unsafe {
        quit_item.setTarget(Some(any_controller));
    }

    menu.addItem(&status_item);
    menu.addItem(&NSMenuItem::separatorItem(mtm));
    menu.addItem(&import_item);
    menu.addItem(&profiles_item);
    menu.addItem(&toggle_item);
    menu.addItem(&split_item);
    menu.addItem(&NSMenuItem::separatorItem(mtm));
    menu.addItem(&install_item);
    menu.addItem(&quit_item);

    // --- Status bar icon ---
    let bar = NSStatusBar::systemStatusBar();
    let bar_item = bar.statusItemWithLength(objc2_app_kit::NSVariableStatusItemLength);
    bar_item.setMenu(Some(&menu));
    bar_item.setVisible(true);
    if let Some(button) = bar_item.button(mtm) {
        button.setTitle(ns_string!("○ AWG"));
    }

    // Left click on the status icon toggles connect/disconnect directly;
    // right click keeps opening the menu. The menu stays attached so AppKit
    // handles right click natively, and a local event monitor swallows left
    // mouse-down events that land on the status item button before the menu
    // can open.
    if let Some(button) = bar_item.button(mtm) {
        let button = button.clone();
        let controller_for_click = controller.clone();
        let handler = RcBlock::new(move |event: NonNull<NSEvent>| -> *mut NSEvent {
            // SAFETY: AppKit passes a valid NSEvent pointer for the lifetime of
            // the callback; we only read it.
            let ev = unsafe { event.as_ref() };
            let Some(mtm) = MainThreadMarker::new() else {
                return event.as_ptr();
            };
            let same_window = match (ev.window(mtm), button.window()) {
                (Some(event_window), Some(button_window)) => {
                    event_window.windowNumber() == button_window.windowNumber()
                }
                _ => false,
            };
            if same_window {
                let point = button.convertPoint_fromView(ev.locationInWindow(), None);
                let bounds = button.bounds();
                let inside = point.x >= bounds.origin.x
                    && point.x <= bounds.origin.x + bounds.size.width
                    && point.y >= bounds.origin.y
                    && point.y <= bounds.origin.y + bounds.size.height;
                if inside {
                    // SAFETY: selector `toggleAction:` is defined on Controller
                    // and runs on the main thread here (local event monitor).
                    let _: () = unsafe {
                        msg_send![&*controller_for_click, toggleAction: std::ptr::null::<AnyObject>()]
                    };
                    return std::ptr::null_mut();
                }
            }
            event.as_ptr()
        });
        // SAFETY: AppKit copies the handler block and invokes it on the main
        // thread for matching events only.
        let monitor = unsafe {
            NSEvent::addLocalMonitorForEventsMatchingMask_handler(
                NSEventMask::LeftMouseDown,
                &handler,
            )
        };
        controller.ivars().event_monitor.replace(monitor);
    }

    controller.ivars().bar_item.replace(Some(bar_item));
    controller.ivars().status_item.replace(Some(status_item));
    controller.ivars().toggle_item.replace(Some(toggle_item));
    controller
        .ivars()
        .profiles_menu
        .replace(Some(profiles_menu));
    controller.ivars().split_full.replace(Some(split_full));
    controller.ivars().split_custom.replace(Some(split_custom));
    controller
        .ivars()
        .split_exclude
        .replace(Some(split_exclude));

    controller.rebuild_profiles_menu();
    controller.refresh_ui();

    // Background status poller on a Condvar (H5): waits with an adaptive
    // timeout instead of the old 10 x 50 ms sleep loop. UI updates stay
    // on the main thread via the event channel.
    let stop_flag = controller.ivars().stop.clone();
    let poll_wake = controller.ivars().poll_wake.clone();
    let version_flag = controller.ivars().version.clone();
    let poll_tx = tx;
    let poll_addr = worker_addr;
    std::thread::spawn(move || loop {
        if stop_flag.load(Ordering::Relaxed) {
            break;
        }
        let gen_before = version_flag.load(Ordering::SeqCst);
        let result = helper::status();
        let interval = poll_interval(&result);
        // Drop the sample if an action started or finished while we probed:
        // a fresher probe (triggered by wake_poller) will replace it.
        if version_flag.load(Ordering::SeqCst) == gen_before {
            if poll_tx
                .send(Event::Poll {
                    gen: gen_before,
                    result,
                })
                .is_err()
            {
                break;
            }
            // Event-driven UI update instead of waiting for the next timer.
            nudge_main_thread(poll_addr);
        }
        let (lock, cond) = &*poll_wake;
        let mut wake = lock.lock().unwrap_or_else(|e| e.into_inner());
        if !*wake {
            wake = cond
                .wait_timeout(wake, interval)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        *wake = false;
    });

    controller.schedule_next_tick();

    app.run();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_interval_adapts_to_helper_state() {
        use std::time::Duration as StdDuration;
        let connected = Ok(HelperStatus {
            state: "connected".to_string(),
            ..HelperStatus::disconnected()
        });
        assert_eq!(poll_interval(&connected), StdDuration::from_millis(500));
        let connecting = Ok(HelperStatus {
            state: "connecting".to_string(),
            ..HelperStatus::disconnected()
        });
        assert_eq!(poll_interval(&connecting), StdDuration::from_millis(500));
        assert_eq!(
            poll_interval(&Ok(HelperStatus::disconnected())),
            StdDuration::from_secs(2)
        );
        assert_eq!(
            poll_interval(&Err(HelperError::Unavailable)),
            StdDuration::from_secs(5)
        );
        assert_eq!(
            poll_interval(&Err(HelperError::Other("x".to_string()))),
            StdDuration::from_secs(2)
        );
    }

    #[test]
    fn human_formatting_and_status_lines() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(2048), "2.0 KB");
        let mut state = State::default();
        state.prefs.profiles = vec!["p1".into()];
        state.prefs.selected = Some("p1".into());
        state.helper = HelperConn::Unavailable;
        assert_eq!(status_line(&state), ERR_NOT_INSTALLED);
        assert_eq!(icon_for(&state), "○ AWG");
        state.helper = HelperConn::Ok(HelperStatus::disconnected());
        assert_eq!(status_line(&state), "Profile: p1 - ready | full tunnel");
        state.helper = HelperConn::Ok(HelperStatus {
            state: "connected".into(),
            rx_bytes: 1024,
            tx_bytes: 2048,
            handshake_age_s: -1,
            ..HelperStatus::disconnected()
        });
        assert_eq!(status_line(&state), "Connecting to p1...");
        assert_eq!(icon_for(&state), "◐ AWG");
        state.helper = HelperConn::Ok(HelperStatus {
            state: "connected".into(),
            rx_bytes: 1024,
            tx_bytes: 2048,
            handshake_age_s: 3,
            ..HelperStatus::disconnected()
        });
        assert_eq!(
            status_line(&state),
            "Connected: p1 | in 1.0 KB | out 2.0 KB | full tunnel"
        );
        assert_eq!(icon_for(&state), "● AWG");
    }

    #[test]
    fn disconnect_pending_updates_icon_and_toggle_immediately() {
        let mut state = State {
            prefs: Prefs {
                profiles: vec!["p1".into()],
                selected: Some("p1".into()),
                ..Prefs::default()
            },
            helper: HelperConn::Ok(HelperStatus {
                state: "connected".into(),
                handshake_age_s: 1,
                ..HelperStatus::disconnected()
            }),
            ..State::default()
        };
        assert_eq!(icon_for(&state), "● AWG");
        assert!(is_tunnel_active(&state));

        // Click 1: disconnect is shown optimistically before any worker reply.
        state.disconnect_pending = true;
        assert_eq!(icon_for(&state), "○ AWG");
        assert_eq!(status_line(&state), "Disconnecting...");
        assert!(!is_tunnel_active(&state));

        // Click 2 (rapid): starts connecting again, pending flags flip.
        state.disconnect_pending = false;
        state.connect_pending = true;
        assert_eq!(icon_for(&state), "◐ AWG");
        assert_eq!(status_line(&state), "Connecting to p1...");
        assert!(is_tunnel_active(&state));

        // Connect completed: no pending flags left.
        state.connect_pending = false;
        state.helper = HelperConn::Ok(HelperStatus {
            state: "connected".into(),
            handshake_age_s: 1,
            ..HelperStatus::disconnected()
        });
        assert_eq!(icon_for(&state), "● AWG");
    }

    #[test]
    fn ui_timer_interval_adapts_and_stays_responsive_while_pending() {
        let mut state = State::default();
        state.prefs.selected = Some("p1".into());
        assert_eq!(ui_interval(&state), Duration::from_secs(2));
        state.helper = HelperConn::Unavailable;
        assert_eq!(ui_interval(&state), Duration::from_secs(5));
        state.helper = HelperConn::Ok(HelperStatus {
            state: "connected".into(),
            ..HelperStatus::disconnected()
        });
        assert_eq!(ui_interval(&state), Duration::from_millis(500));
        state.helper = HelperConn::Ok(HelperStatus::disconnected());
        assert_eq!(ui_interval(&state), Duration::from_secs(2));
        state.disconnect_pending = true;
        assert_eq!(ui_interval(&state), Duration::from_millis(500));
        state.disconnect_pending = false;
        state.connect_pending = true;
        assert_eq!(ui_interval(&state), Duration::from_millis(500));
    }

    #[test]
    fn stale_generations_are_rejected() {
        assert!(event_is_current(7, 7));
        assert!(!event_is_current(6, 7));
        assert!(!event_is_current(8, 7));
    }

    #[test]
    fn rapid_toggle_pending_flags_are_exclusive() {
        let mut state = State::default();
        state.prefs.selected = Some("p1".into());
        state.prefs.profiles = vec!["p1".into()];
        state.helper = HelperConn::Ok(HelperStatus::disconnected());

        state.connect_pending = true;
        state.disconnect_pending = false;
        assert_eq!(icon_for(&state), "◐ AWG");
        state.disconnect_pending = true;
        state.connect_pending = false;
        assert_eq!(icon_for(&state), "○ AWG");
        assert_eq!(status_line(&state), "Disconnecting...");
        state.disconnect_pending = false;
        state.connect_pending = true;
        assert_eq!(icon_for(&state), "◐ AWG");
    }

    #[test]
    fn reimport_notice_is_shown_until_cleared() {
        let mut state = State::default();
        state.set_info_sticky(MSG_REIMPORT_ONCE);
        assert_eq!(status_line(&state), MSG_REIMPORT_ONCE);
        state.clear_notice();
        assert_eq!(status_line(&state), MSG_NO_PROFILE);
    }
}
