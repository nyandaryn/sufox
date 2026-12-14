//! Sufox desktop app.
//!
//! The broker starts this program itself and hands it a one-time token on stdin. With that token the app
//! opens the broker's admin channel: the only place where requests are approved and secrets are entered.
//! Started any other way (from a menu, a terminal, another program) it has no token and only asks the
//! broker to open the real instance.
//!
//! The web page inside has no file system, shell, network or clipboard API. It can call exactly one
//! thing, `admin_call`, and that forwards a fixed list of method names to the broker.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType, WindowEvent};
use tokio::sync::oneshot;

/// Everything the page may ask the broker for. Kept in step with the broker by a test
/// (tests/integration/desktop-contract.test.ts).
const ADMIN_METHODS: &[&str] = &[
    "admin.subscribe",
    "state.get",
    "doctor.run",
    "requests.list",
    "requests.get",
    "requests.approve",
    "requests.deny",
    "requests.filePreview",
    "batches.get",
    "batches.decide",
    "batches.deny",
    "hosts.list",
    "hosts.discover",
    "hosts.inspect",
    "hosts.register",
    "hosts.registerLocal",
    "hosts.reverify",
    "hosts.update",
    "hosts.delete",
    "hosts.probe",
    "hosts.generateKey",
    "hosts.setupScript",
    "hosts.setupOptions",
    "hosts.runSetup",
    "hosts.adoptSetup",
    "credentials.set",
    "credentials.linkArx",
    "credentials.delete",
    "credentials.test",
    "vaults.status",
    "vaults.fileInit",
    "vaults.fileUnlock",
    "vaults.lock",
    "vaults.arxConfigure",
    "vaults.arxLogin",
    "vaults.arxSearch",
    "vaults.arxSyncStatus",
    "vaults.arxSync",
    "vaults.arxRestore",
    "vaults.arxSyncSettings",
    "vaults.setManaged",
    "remote.publicKey",
    "permissions.list",
    "permissions.create",
    "permissions.revoke",
    "sessions.list",
    "audit.query",
    "audit.verify",
    "settings.get",
    "settings.update",
    "broker.lock",
    "broker.unlock",
    "broker.panic",
];

/// Variables that load foreign code into a GTK/WebKit process or open it to remote control. The broker
/// starts this app with a clean environment, so any of them means someone else is running it.
const INJECTION_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "GTK_MODULES",
    "GTK3_MODULES",
    "GTK_PATH",
    "GIO_EXTRA_MODULES",
    "WEBKIT_INSPECTOR_SERVER",
    "WEBKIT_INSPECTOR_HTTP_SERVER",
    // GTK_DEBUG=interactive opens the GTK inspector on the window.
    "GTK_DEBUG",
];

struct Admin {
    writer: Mutex<UnixStream>,
    pending: Mutex<HashMap<u64, oneshot::Sender<Value>>>,
    next_id: AtomicU64,
    /// Where the broker asked this instance to open (set once, taken by the page).
    initial: Mutex<Option<Value>>,
}

impl Admin {
    fn send(&self, method: &str, params: Value) -> Result<oneshot::Receiver<Value>, ()> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.pending.lock().map_err(|_| ())?.insert(id, tx);
        let line = format!("{}\n", json!({ "id": id, "method": method, "params": params }));
        let mut writer = self.writer.lock().map_err(|_| ())?;
        if writer.write_all(line.as_bytes()).is_err() {
            if let Ok(mut pending) = self.pending.lock() {
                pending.remove(&id);
            }
            return Err(());
        }
        Ok(rx)
    }

    /// Fire and forget, for tray actions.
    fn notify(&self, method: &str, params: Value) {
        let _ = self.send(method, params);
    }
}

fn error(code: &str, message: &str) -> Value {
    json!({ "code": code, "message": message })
}

#[tauri::command]
async fn admin_call(admin: State<'_, Arc<Admin>>, method: String, params: Option<Value>) -> Result<Value, Value> {
    if !ADMIN_METHODS.contains(&method.as_str()) {
        return Err(error("FORBIDDEN", "this call is not available to the page"));
    }
    let rx = admin
        .send(&method, params.unwrap_or(Value::Null))
        .map_err(|_| error("BROKER_UNAVAILABLE", "the connection to the Sufox broker is closed"))?;
    // Approvals that need the operating system's confirmation stay open while its dialog is shown.
    // Setting a server up copies a program there, which can take minutes on a slow link.
    let wait = if method == "hosts.runSetup" { 25 * 60 } else { 200 };
    match tokio::time::timeout(Duration::from_secs(wait), rx).await {
        Ok(Ok(reply)) => {
            if reply.get("ok").and_then(Value::as_bool) == Some(true) {
                Ok(reply.get("result").cloned().unwrap_or(Value::Null))
            } else {
                Err(reply.get("error").cloned().unwrap_or_else(|| error("INTERNAL", "malformed reply")))
            }
        }
        _ => Err(error("BROKER_UNAVAILABLE", "the Sufox broker did not answer")),
    }
}

#[tauri::command]
fn initial_view(admin: State<'_, Arc<Admin>>) -> Option<Value> {
    admin.initial.lock().ok().and_then(|mut v| v.take())
}

fn show_main(app: &AppHandle, attention: bool) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        if attention {
            let _ = window.request_user_attention(Some(UserAttentionType::Critical));
        }
    }
}

fn reader_loop(app: AppHandle, admin: Arc<Admin>, mut reader: BufReader<UnixStream>) {
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else { continue };
        if let Some(event) = msg.get("event").and_then(Value::as_str) {
            let data = msg.get("data").cloned().unwrap_or(Value::Null);
            let pending = event == "request" && data.get("pending").and_then(Value::as_bool) == Some(true);
            if pending || event == "navigate" {
                show_main(&app, pending);
            }
            let _ = app.emit("sufox-event", json!({ "event": event, "data": data }));
        } else if let Some(id) = msg.get("id").and_then(Value::as_u64) {
            let waiter = admin.pending.lock().ok().and_then(|mut p| p.remove(&id));
            if let Some(tx) = waiter {
                let _ = tx.send(msg);
            }
        }
    }
    // The token belongs to this process and this broker. When the broker goes away there is nothing left
    // to show; it starts a fresh instance when one is needed.
    let _ = app.emit("sufox-event", json!({ "event": "disconnected", "data": null }));
    std::thread::sleep(Duration::from_millis(1200));
    app.exit(0);
}

struct Boot {
    token: String,
    admin_socket: String,
}

fn read_boot() -> Option<Boot> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return None;
    }
    let mut line = String::new();
    BufReader::new(stdin.lock().take(8192)).read_line(&mut line).ok()?;
    let v: Value = serde_json::from_str(line.trim()).ok()?;
    Some(Boot {
        token: v.get("token")?.as_str()?.to_string(),
        admin_socket: v.get("adminSocket")?.as_str()?.to_string(),
    })
}

fn agent_socket_path() -> PathBuf {
    if let Some(home) = std::env::var_os("SUFOX_HOME") {
        return PathBuf::from(home).join("run").join("agent.sock");
    }
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(format!("/tmp/sufox-{}", unsafe { libc::getuid() })));
    base.join("sufox").join("agent.sock")
}

/// No token: ask the broker, over the ordinary client channel, to open the real instance.
fn launcher() -> i32 {
    let Ok(mut stream) = UnixStream::connect(agent_socket_path()) else {
        eprintln!("Sufox: the broker is not running. Start it with: sufox daemon start");
        return 69;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let hello = json!({ "id": 1, "method": "hello", "params": { "client": { "kind": "other", "name": "sufox-desktop launcher" } } });
    let open = json!({ "id": 2, "method": "ui.open", "params": { "view": "requests" } });
    if stream.write_all(format!("{hello}\n{open}\n").as_bytes()).is_err() {
        return 69;
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    for _ in 0..2 {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return 69;
        }
    }
    let reply: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
    if reply.pointer("/result/opened").and_then(Value::as_bool) == Some(true) {
        0
    } else {
        eprintln!(
            "Sufox: the desktop app could not be opened: {}",
            reply.pointer("/result/detail").and_then(Value::as_str).unwrap_or("unknown reason")
        );
        69
    }
}

fn harden() {
    // Not dumpable: other processes of the same user cannot attach a debugger to this process or read its
    // memory through /proc, and it leaves no core file. (WebKit's helper processes are separate programs
    // and are not covered; see docs/security.md.)
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
    }
}

fn main() {
    harden();
    let Some(boot) = read_boot() else {
        std::process::exit(launcher());
    };
    for name in INJECTION_VARS {
        if std::env::var_os(name).is_some_and(|v| !v.is_empty()) {
            eprintln!("Sufox: refusing to open the admin channel with {name} set");
            std::process::exit(78);
        }
    }

    let Ok(stream) = UnixStream::connect(&boot.admin_socket) else {
        eprintln!("Sufox: the broker's admin channel is not reachable");
        std::process::exit(69);
    };
    let Ok(read_half) = stream.try_clone() else { std::process::exit(70) };
    let mut reader = BufReader::new(read_half);
    let mut writer = stream;
    let hello = json!({ "id": 0, "method": "admin.hello", "params": { "token": boot.token } });
    if writer.write_all(format!("{hello}\n").as_bytes()).is_err() {
        std::process::exit(69);
    }
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        std::process::exit(69);
    }
    let reply: Value = serde_json::from_str(&line).unwrap_or(Value::Null);
    if reply.get("ok").and_then(Value::as_bool) != Some(true) {
        eprintln!("Sufox: the broker did not accept this instance");
        std::process::exit(77);
    }
    let initial = reply.pointer("/result/navigate").cloned().filter(|v| !v.is_null());

    let admin = Arc::new(Admin {
        writer: Mutex::new(writer),
        pending: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(1),
        initial: Mutex::new(initial),
    });
    let reader_slot = Mutex::new(Some(reader));
    let admin_for_setup = admin.clone();

    tauri::Builder::default()
        .manage(admin)
        .invoke_handler(tauri::generate_handler![admin_call, initial_view])
        .on_window_event(|window, event| {
            // Closing the window keeps the app in the tray: the next request can show it at once.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(move |app| {
            let handle = app.handle().clone();
            if let Some(reader) = reader_slot.lock().ok().and_then(|mut r| r.take()) {
                let admin = admin_for_setup.clone();
                std::thread::spawn(move || reader_loop(handle, admin, reader));
            }

            let open = MenuItem::with_id(app, "open", "Open Sufox", true, None::<&str>)?;
            let lock = MenuItem::with_id(app, "lock", "Lock", true, None::<&str>)?;
            let panic = MenuItem::with_id(app, "panic", "Emergency stop", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(app, &[&open, &lock, &panic, &separator, &quit])?;
            let admin = admin_for_setup.clone();
            let mut tray = TrayIconBuilder::with_id("sufox")
                .tooltip("Sufox")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(move |app, event| match event.id().as_ref() {
                    "open" => show_main(app, false),
                    "lock" => admin.notify("broker.lock", json!({ "reason": "locked from the tray" })),
                    "panic" => {
                        admin.notify("broker.panic", Value::Null);
                        show_main(app, false);
                    }
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                        show_main(tray.app_handle(), false);
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            // A desktop without a tray still gets the window; the tray is a convenience.
            let _ = tray.build(app);
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("failed to start the Sufox desktop app");
}
