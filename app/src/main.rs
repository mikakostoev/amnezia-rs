//! AmneziaRust menu bar app.
//!
//! Pure client of the root `utun-helper` over `/var/run/amneziars-helper.sock`.
//! No Network Extension, no SOCKS/system proxy, no embedded VPN engine:
//! profiles live in the macOS Keychain, non-secret preferences in
//! `~/Library/Application Support/AmneziaRust/prefs.json`, and all tunnel
//! work happens in the helper.
//!
//! CLI check-only mode:
//!   amnezia-menubar /path/to/file.conf   — validate and print a safe summary.

mod helper;
mod keychain;
mod prefs;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use block2::RcBlock;
use helper::{HelperError, HelperStatus};
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObject, Sel};
use objc2::{define_class, msg_send, sel, DefinedClass, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSEvent, NSEventMask, NSMenu, NSMenuItem,
    NSStatusBar, NSStatusItem,
};
use objc2_foundation::{ns_string, MainThreadMarker, NSObjectProtocol, NSString, NSTimer};
use prefs::{Prefs, SplitPrefs};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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
                state.prefs.selected = Some(name);
                if let Err(e) = prefs::save_prefs(&state.prefs) {
                    state.set_error(format!("could not save preferences: {e}"));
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
                state.prefs.split = SplitPrefs::Full;
                match prefs::save_prefs(&state.prefs) {
                    Ok(()) => {
                        if active {
                            state.set_info("Reconnect to apply split settings");
                        }
                    }
                    Err(e) => state.set_error(format!("could not save preferences: {e}")),
                }
            });
        }

        #[unsafe(method(splitCustomAction:))]
        fn split_custom_action(&self, _sender: Option<&AnyObject>) {
            self.run(|| {
                let Some(path) = rfd::FileDialog::new()
                    .add_filter("Address list (.txt)", &["txt"])
                    .set_title("Addresses file - one IP or IP/prefix per line")
                    .pick_file()
                else {
                    return;
                };
                match read_split_file(&path) {
                    Ok(cidrs) => {
                        let mut state = self.ivars().state.borrow_mut();
                        let active = is_tunnel_active(&state);
                        state.clear_notice();
                        state.prefs.split = SplitPrefs::Custom { cidrs };
                        match prefs::save_prefs(&state.prefs) {
                            Ok(()) => {
                                if active {
                                    state.set_info("Reconnect to apply split settings");
                                }
                            }
                            Err(e) => {
                                state.set_error(format!("could not save preferences: {e}"))
                            }
                        }
                    }
                    Err(e) => {
                        let mut state = self.ivars().state.borrow_mut();
                        state.set_error(e);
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
        let (icon, line, toggle_title, full_on, custom_on, selected_idx, can_remove) = {
            let mut state = self.ivars().state.borrow_mut();
            state.prune_notice();
            let icon = icon_for(&state);
            let line = status_line(&state);
            let toggle_title = if is_tunnel_active(&state) {
                "Disconnect"
            } else {
                "Connect"
            };
            let (full_on, custom_on) = match &state.prefs.split {
                SplitPrefs::Full => (true, false),
                SplitPrefs::Custom { .. } => (false, true),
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
        SplitPrefs::Custom { cidrs } => format!("my addresses only ({})", cidrs.len()),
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

fn sanitize_profile_name(raw: &str) -> String {
    let clean: String = raw.chars().filter(|c| !c.is_control()).take(128).collect();
    let trimmed = clean.trim().to_string();
    if trimmed.is_empty() {
        "config".to_string()
    } else {
        trimmed
    }
}

fn file_stem_name(path: &Path) -> String {
    let raw = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_string());
    sanitize_profile_name(&raw)
}

fn read_config_file(path: &Path) -> Result<(String, String), String> {
    let meta = fs::metadata(path).map_err(|_| "could not read file".to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > utun_proto::config::MAX_CONFIG_BYTES as u64 {
        return Err("configuration exceeds maximum size".to_string());
    }
    let mut data = fs::read(path).map_err(|_| "could not read file".to_string())?;
    if data.len() > utun_proto::config::MAX_CONFIG_BYTES {
        utun_proto::wipe_bytes(&mut data);
        return Err("configuration exceeds maximum size".to_string());
    }
    let text = match String::from_utf8(data) {
        Ok(text) => text,
        Err(e) => {
            let mut bad = e.into_bytes();
            utun_proto::wipe_bytes(&mut bad);
            return Err("file is not valid UTF-8".to_string());
        }
    };
    Ok((file_stem_name(path), text))
}

fn read_split_file(path: &Path) -> Result<Vec<String>, String> {
    let meta = fs::metadata(path).map_err(|_| "could not read file".to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    if meta.len() > 1024 * 1024 {
        return Err("address list is too large".to_string());
    }
    let text = fs::read_to_string(path).map_err(|_| "could not read file".to_string())?;
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cidr =
            prefs::normalize_cidr(trimmed).map_err(|e| format!("bad line {}: {}", idx + 1, e))?;
        if seen.insert(cidr.clone()) {
            out.push(cidr);
        }
    }
    if out.is_empty() {
        return Err("list is empty".to_string());
    }
    Ok(out)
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
    let (name, mut text) = match read_config_file(&path) {
        Ok(value) => value,
        Err(e) => {
            state.set_error(e);
            return false;
        }
    };
    if let Err(e) = utun_proto::config::validate_conf_named(&text, Some(name.clone())) {
        utun_proto::wipe_string(&mut text);
        state.set_error(format!("invalid config: {e}"));
        return false;
    }
    if is_tunnel_active(state) {
        utun_proto::wipe_string(&mut text);
        state.set_info("Disconnect first to import a profile");
        return false;
    }
    if let Err(e) = keychain::save_profile(&name, text.as_bytes()) {
        utun_proto::wipe_string(&mut text);
        state.set_error(e);
        return false;
    }
    utun_proto::wipe_string(&mut text);

    state.clear_notice();
    if !state.prefs.profiles.iter().any(|p| p == &name) {
        state.prefs.profiles.push(name.clone());
    }
    state.prefs.selected = Some(name);
    if let Err(e) = prefs::save_prefs(&state.prefs) {
        state.set_error(format!("could not save preferences: {e}"));
    }
    true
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
    if let Err(e) = keychain::delete_profile(&name) {
        state.set_error(e);
        return false;
    }
    state.prefs.profiles.retain(|p| p != &name);
    state.prefs.selected = state.prefs.profiles.first().cloned();
    state.clear_notice();
    if let Err(e) = prefs::save_prefs(&state.prefs) {
        state.set_error(format!("could not save preferences: {e}"));
    }
    true
}

fn connect_worker(name: &str, split: &SplitPrefs) -> Result<(), HelperError> {
    let bytes = match keychain::load_profile(name) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            return Err(HelperError::Other(format!(
                "profile '{name}' not found in Keychain"
            )))
        }
        Err(e) => return Err(HelperError::Other(e)),
    };
    let mut text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(e) => {
            // H2: wipe the erroneous UTF-8 copy (secret material) before
            // returning; the plain String drop would not zeroize it.
            let mut bad = e.into_bytes();
            utun_proto::wipe_bytes(&mut bad);
            return Err(HelperError::Other(
                "saved profile is not valid UTF-8".to_string(),
            ));
        }
    };
    // No local validation (H8): the root helper is the validation
    // authority at its IPC boundary and returns the same sanitized
    // errors; validating twice only duplicated the parse cost. The
    // standalone check-only CLI mode still validates locally.
    let mut b64 = STANDARD.encode(text.as_bytes());
    utun_proto::wipe_string(&mut text);
    let mut req = json!({ "op": "connect", "config_b64": &b64 });
    utun_proto::wipe_string(&mut b64);
    if let SplitPrefs::Custom { cidrs } = split {
        if let Some(obj) = req.as_object_mut() {
            obj.insert("allowed_ips".to_string(), json!(cidrs));
            obj.insert("apply_dns".to_string(), json!(false));
        }
    }
    let result = helper::request_connect(&req);
    if let Some(Value::String(s)) = req.get_mut("config_b64") {
        utun_proto::wipe_string(s);
    }
    let _value = result?;
    Ok(())
}

fn repo_root_from_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let root = exe.ancestors().nth(4)?.to_path_buf();
    if root.join("scripts").join("install-helper.sh").is_file() {
        Some(root)
    } else {
        None
    }
}

/// sha256 hashes of the installer inputs, embedded at build time by
/// `app/make-app.sh` (H3 trust chain). Empty in plain `cargo build` dev
/// builds, in which case installation fails closed (see
/// `verify_install_resources`).
const EMBEDDED_INSTALL_SCRIPT_SHA256: &str = match option_env!("AMNEZIARS_INSTALL_SCRIPT_SHA256") {
    Some(v) => v,
    None => "",
};
const EMBEDDED_HELPER_BINARY_SHA256: &str = match option_env!("AMNEZIARS_HELPER_BINARY_SHA256") {
    Some(v) => v,
    None => "",
};
const EMBEDDED_HELPER_PLIST_SHA256: &str = match option_env!("AMNEZIARS_HELPER_PLIST_SHA256") {
    Some(v) => v,
    None => "",
};

/// Files the root installer will execute/install, and the containing
/// `.app` bundle when running from one.
#[derive(Debug, Clone)]
struct InstallResources {
    script: PathBuf,
    helper: PathBuf,
    plist: PathBuf,
    bundle: Option<PathBuf>,
}

fn sha256_hex_of_file(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file =
        fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

/// Fail-closed verification of the installer inputs against the hashes
/// embedded at build time (H3). Empty expected hashes (dev builds not
/// produced by make-app.sh) and any mismatch refuse installation, so a
/// tampered file under ~/Applications or in a repo checkout cannot be
/// executed as root.
fn verify_install_resources(
    resources: &InstallResources,
    expected_script: &str,
    expected_helper: &str,
    expected_plist: &str,
) -> Result<(), String> {
    for (label, path, expected) in [
        ("install script", &resources.script, expected_script),
        ("helper binary", &resources.helper, expected_helper),
        ("plist template", &resources.plist, expected_plist),
    ] {
        if expected.is_empty() {
            return Err(format!(
                "{label} sha256 not embedded in this build - rebuild via app/make-app.sh"
            ));
        }
        let actual = sha256_hex_of_file(path)?;
        if actual != expected {
            return Err(format!(
                "{label} sha256 mismatch (expected {expected}, got {actual}) - refusing to install from tampered files"
            ));
        }
    }
    Ok(())
}

/// Locate installer inputs: inside the signed `.app` bundle
/// (`Contents/Resources`, produced by make-app.sh) when running bundled,
/// otherwise the repo checkout layout (dev fallback, same verification).
fn locate_install_resources() -> Result<InstallResources, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))?;
    if let Some(macos_dir) = exe.parent() {
        if let Some(contents_dir) = macos_dir.parent() {
            if let Some(bundle_dir) = contents_dir.parent() {
                let in_bundle = macos_dir.file_name().map(|n| n == "MacOS").unwrap_or(false)
                    && contents_dir
                        .file_name()
                        .map(|n| n == "Contents")
                        .unwrap_or(false)
                    && bundle_dir.extension().map(|e| e == "app").unwrap_or(false);
                if in_bundle {
                    let resources_dir = contents_dir.join("Resources");
                    let script = resources_dir.join("install-helper.sh");
                    if script.is_file() {
                        return Ok(InstallResources {
                            script,
                            helper: resources_dir.join("utun-helper"),
                            plist: resources_dir.join("dev.amneziars.helper.plist"),
                            bundle: Some(bundle_dir.to_path_buf()),
                        });
                    }
                }
            }
        }
    }
    let root = repo_root_from_exe()
        .ok_or_else(|| "could not locate app bundle or repository root".to_string())?;
    Ok(InstallResources {
        script: root.join("scripts").join("install-helper.sh"),
        helper: root.join("target/release/utun-helper"),
        plist: root.join("helper/launchd/dev.amneziars.helper.plist"),
        bundle: None,
    })
}

fn verify_app_bundle_signature(bundle: &Path) -> Result<(), String> {
    let output = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict"])
        .arg(bundle)
        .output()
        .map_err(|e| format!("could not run codesign: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(
            "app bundle signature verification failed - refusing to install helper from a tampered bundle"
                .to_string(),
        )
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn applescript_literal(s: &str) -> Result<String, String> {
    if s.chars().any(|c| c == '\n' || c == '\r' || c.is_control()) {
        return Err("command contains control characters".to_string());
    }
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

fn osascript_install_script(
    resources: &InstallResources,
    uid: u32,
    expected_script_sha256: &str,
    expected_helper_sha256: &str,
    expected_plist_sha256: &str,
) -> Result<String, String> {
    let script = &resources.script;
    if !script.is_file() {
        return Err("install script not found".to_string());
    }
    let helper = &resources.helper;
    let helper_ready = helper.is_file()
        && helper
            .metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false);
    if !helper_ready {
        return Err("helper binary not found (run ./app/make-app.sh first)".to_string());
    }
    let script_str = script
        .to_str()
        .ok_or_else(|| "install script path is not valid UTF-8".to_string())?;
    // The expected hashes travel with the command so the root script
    // re-verifies them as root immediately before installing (H3): a
    // swap between this check and the admin prompt still fails closed.
    let command = format!(
        "/bin/bash {} --as-root --allowed-uid {} --expected-script-sha256 {} --expected-helper-sha256 {} --expected-plist-sha256 {}",
        shell_single_quote(script_str),
        uid,
        expected_script_sha256,
        expected_helper_sha256,
        expected_plist_sha256
    );
    let literal = applescript_literal(&command)?;
    Ok(format!(
        "do shell script {} with administrator privileges",
        literal
    ))
}

fn run_admin_install() -> Result<(), String> {
    let resources = locate_install_resources()?;
    verify_install_resources(
        &resources,
        EMBEDDED_INSTALL_SCRIPT_SHA256,
        EMBEDDED_HELPER_BINARY_SHA256,
        EMBEDDED_HELPER_PLIST_SHA256,
    )?;
    if let Some(bundle) = &resources.bundle {
        verify_app_bundle_signature(bundle)?;
    }
    let uid = unsafe { libc::getuid() };
    if uid == 0 {
        return Err("refusing to install helper from a root session".to_string());
    }
    let script = osascript_install_script(
        &resources,
        uid,
        EMBEDDED_INSTALL_SCRIPT_SHA256,
        EMBEDDED_HELPER_BINARY_SHA256,
        EMBEDDED_HELPER_PLIST_SHA256,
    )?;
    let output = std::process::Command::new("/usr/bin/osascript")
        .arg("-e")
        .arg(&script)
        .output()
        .map_err(|e| format!("could not run osascript: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr_raw = String::from_utf8_lossy(&output.stderr);
        if stderr_raw.contains("-128") || stderr_raw.contains("User canceled") {
            return Err("helper installation canceled - press Connect to try again".to_string());
        }
        let stderr = sanitize_text(&stderr_raw);
        if !stderr.is_empty() {
            Err(format!("helper installation failed: {stderr}"))
        } else {
            Err(format!(
                "helper installation failed (osascript exited with {})",
                output.status
            ))
        }
    }
}

fn check_only(path: &Path) -> i32 {
    match read_config_file(path) {
        Ok((name, mut text)) => {
            match utun_proto::config::validate_conf_named(&text, Some(name.clone())) {
                Ok(mut valid) => {
                    println!("Config is OK: profile '{}': {}", name, valid.summary());
                    // H2: wipe vendor key strings before the wrapper drops.
                    valid.zeroize_keys();
                    utun_proto::wipe_string(&mut text);
                    0
                }
                Err(e) => {
                    utun_proto::wipe_string(&mut text);
                    println!("Error: {e}");
                    1
                }
            }
        }
        Err(e) => {
            println!("Error: {e}");
            1
        }
    }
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
    if let Some(path) = std::env::args().nth(1) {
        std::process::exit(check_only(&PathBuf::from(path)));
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
                    let result = run_admin_install();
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
        "Only my addresses (from file)...",
        Some(sel!(splitCustomAction:)),
    );
    unsafe {
        split_custom.setTarget(Some(any_controller));
    }
    let split_submenu = NSMenu::initWithTitle(NSMenu::alloc(mtm), ns_string!("Split tunneling"));
    split_submenu.addItem(&split_full);
    split_submenu.addItem(&split_custom);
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
    fn install_resource_verification_refuses_tampered_files() {
        let dir = std::env::temp_dir().join(format!(
            "amnezia-install-verify-test-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("install-helper.sh");
        let helper = dir.join("utun-helper");
        let plist = dir.join("dev.amneziars.helper.plist");
        fs::write(&script, "#!/bin/bash\necho original\n").unwrap();
        fs::write(&helper, b"fake-helper-binary").unwrap();
        fs::write(&plist, "<plist>original</plist>").unwrap();
        let resources = InstallResources {
            script: script.clone(),
            helper: helper.clone(),
            plist: plist.clone(),
            bundle: None,
        };
        let hs = sha256_hex_of_file(&script).unwrap();
        let hh = sha256_hex_of_file(&helper).unwrap();
        let hp = sha256_hex_of_file(&plist).unwrap();
        assert_eq!(hs.len(), 64);
        assert!(verify_install_resources(&resources, &hs, &hh, &hp).is_ok());

        // Tamper simulation (H3 acceptance): any changed installer input
        // must refuse installation.
        fs::write(&script, "#!/bin/bash\necho TAMPERED\n").unwrap();
        let err = verify_install_resources(&resources, &hs, &hh, &hp).unwrap_err();
        assert!(err.contains("mismatch"), "unexpected error: {err}");
        assert!(err.contains("install script"), "unexpected error: {err}");
        fs::write(&script, "#!/bin/bash\necho original\n").unwrap();
        fs::write(&helper, b"tampered-helper").unwrap();
        let err = verify_install_resources(&resources, &hs, &hh, &hp).unwrap_err();
        assert!(err.contains("helper binary"), "unexpected error: {err}");

        // Missing embedded hashes (plain cargo dev build) fail closed.
        let err = verify_install_resources(&resources, "", "", "").unwrap_err();
        assert!(err.contains("not embedded"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn applescript_escaping_roundtrips_quotes_and_backslashes() {
        let command = "/bin/bash '/Users/example/My Projects/a\"b\\c/install-helper.sh' --as-root --allowed-uid 501";
        let literal = applescript_literal(command).unwrap();
        assert_eq!(
            literal,
            "\"/bin/bash '/Users/example/My Projects/a\\\"b\\\\c/install-helper.sh' --as-root --allowed-uid 501\""
        );
        assert!(applescript_literal("line\nbreak").is_err());
        assert_eq!(shell_single_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn split_file_parser_normalizes_and_rejects_empty() {
        let dir = std::env::temp_dir().join(format!("amnezia-app-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("split.txt");
        fs::write(&path, "# comment\n192.0.2.7\n2001:db8::/32\n192.0.2.7\n").unwrap();
        let list = read_split_file(&path).unwrap();
        assert_eq!(list, vec!["192.0.2.7/32", "2001:db8::/32"]);
        fs::write(&path, "# only comments\n\n").unwrap();
        assert!(read_split_file(&path).is_err());
        let _ = fs::remove_dir_all(&dir);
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
