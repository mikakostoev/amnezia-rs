//! Canonical `amnezia` CLI: the primary interface of the application.
//!
//! The menu bar UI is a thin frontend over the same [`crate::service`]
//! layer; this module is the other frontend over it. Contracts:
//!
//! * Non-interactive: no prompts (helper installation uses the macOS
//!   system admin-authorization dialog, which is part of the OS, not a
//!   CLI prompt).
//! * `--json`: exactly one JSON object on stdout, success or failure:
//!   `{"ok":true,"command":...}` or
//!   `{"ok":false,"command":...,"code":...,"error":...}`.
//! * Exit codes: 0 ok · 1 operation failed · 2 usage ·
//!   3 helper unavailable · 4 invalid input.
//! * Errors never echo secret material or rejected config values.
//!
//! Adding a feature means: implement it in `service`, add a command
//! here, document it in `docs/CLI.md`, and cover the JSON shape with a
//! test. See AGENTS.md ("CLI-first architecture").

use serde_json::{json, Map, Value};
use std::path::PathBuf;
use std::time::Duration;

use crate::helper::{self, CallError};
use crate::install;
use crate::prefs::{self, Prefs, SplitPrefs};
use crate::service::{self, ServiceError, ServiceErrorKind};

pub const EXIT_OK: i32 = 0;
pub const EXIT_FAILED: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_HELPER_UNAVAILABLE: i32 = 3;
pub const EXIT_INVALID_INPUT: i32 = 4;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
const GUARD_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone)]
pub struct GlobalOpts {
    pub json: bool,
    pub quiet: bool,
    pub socket: PathBuf,
    pub timeout: Option<Duration>,
}

impl Default for GlobalOpts {
    fn default() -> Self {
        Self {
            json: false,
            quiet: false,
            socket: PathBuf::from(helper::SOCKET_PATH),
            timeout: None,
        }
    }
}

impl GlobalOpts {
    fn fast_timeout(&self) -> Duration {
        self.timeout.unwrap_or(DEFAULT_TIMEOUT)
    }
    fn guard_timeout(&self) -> Duration {
        self.timeout.unwrap_or(GUARD_TIMEOUT)
    }
    fn slow_timeout(&self) -> Duration {
        self.timeout.unwrap_or(helper::SLOW_TIMEOUT)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Status,
    Ping,
    Stats,
    Doctor,
    Connect {
        profile: Option<String>,
        file: Option<PathBuf>,
        allowed_ips: Option<Vec<String>>,
        no_dns: bool,
    },
    Disconnect,
    Check {
        path: PathBuf,
    },
    ProfileList,
    ProfileAdd {
        name: Option<String>,
        file: PathBuf,
        select: bool,
    },
    ProfileRemove {
        name: String,
    },
    ProfileSelect {
        name: String,
    },
    SplitShow,
    SplitFull,
    SplitCustom {
        file: Option<PathBuf>,
        cidrs: Vec<String>,
        domains: Vec<String>,
    },
    SplitExclude {
        file: Option<PathBuf>,
        cidrs: Vec<String>,
        domains: Vec<String>,
    },
    HelperStatus,
    HelperInstall,
    Version,
    Help(Option<String>),
}

/// A failed outcome, rendered either as one JSON object (`--json`) or as
/// `error: ...` on stderr (plus optional usage text / stdout detail).
#[derive(Debug, Clone)]
struct Failure {
    command: String,
    code: String,
    message: String,
    exit: i32,
    extra: Map<String, Value>,
    usage: Option<String>,
    stdout: String,
}

impl Failure {
    fn usage(command: &str, message: impl Into<String>) -> Self {
        Self {
            command: command.to_string(),
            code: "usage".to_string(),
            message: message.into(),
            exit: EXIT_USAGE,
            extra: Map::new(),
            usage: Some(help_text(Some(command)).to_string()),
            stdout: String::new(),
        }
    }

    fn from_service(command: &str, e: ServiceError) -> Self {
        let code = e.code().to_string();
        let exit = e.exit_code();
        Self {
            command: command.to_string(),
            code,
            message: e.message,
            exit,
            extra: Map::new(),
            usage: None,
            stdout: String::new(),
        }
    }

    fn with_extra(mut self, extra: Map<String, Value>) -> Self {
        self.extra = extra;
        self
    }

    fn with_stdout(mut self, stdout: String) -> Self {
        self.stdout = stdout;
        self
    }
}

type CmdResult = Result<(Value, String), Box<Failure>>;

fn err<T>(command: &str, e: ServiceError) -> Result<T, Box<Failure>> {
    Err(Box::new(Failure::from_service(command, e)))
}

/// CLI entry point. `args` excludes the program name.
pub fn run(args: Vec<String>) -> i32 {
    let (opts, result) = match parse(args) {
        Ok((opts, command)) => {
            let result = execute(&opts, &command);
            (opts, result)
        }
        Err((opts, failure)) => (opts, Err(failure)),
    };
    match result {
        Ok((json_value, human)) => {
            if opts.json {
                println!("{}", json_value);
            } else if !opts.quiet && !human.is_empty() {
                print!("{}", ensure_newline(&human));
            }
            EXIT_OK
        }
        Err(failure) => {
            if opts.json {
                let mut obj = Map::new();
                obj.insert("ok".to_string(), json!(false));
                obj.insert("command".to_string(), json!(failure.command));
                obj.insert("code".to_string(), json!(failure.code));
                obj.insert("error".to_string(), json!(failure.message));
                for (k, v) in &failure.extra {
                    obj.insert(k.clone(), v.clone());
                }
                if let Some(usage) = &failure.usage {
                    obj.insert("usage".to_string(), json!(usage));
                }
                println!("{}", Value::Object(obj));
            } else {
                if !failure.stdout.is_empty() {
                    print!("{}", ensure_newline(&failure.stdout));
                }
                eprintln!("error: {}", failure.message);
                if let Some(usage) = &failure.usage {
                    eprint!("{}", ensure_newline(usage));
                }
            }
            failure.exit
        }
    }
}

fn ensure_newline(s: &str) -> String {
    if s.ends_with('\n') {
        s.to_string()
    } else {
        format!("{s}\n")
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

fn parse(args: Vec<String>) -> Result<(GlobalOpts, Command), (GlobalOpts, Box<Failure>)> {
    // Boolean globals are accepted anywhere (they never take values).
    let mut json = false;
    let mut quiet = false;
    let mut rest: Vec<String> = Vec::with_capacity(args.len());
    for token in args {
        match token.as_str() {
            "--json" => json = true,
            "-q" | "--quiet" => quiet = true,
            _ => rest.push(token),
        }
    }
    let mut opts = GlobalOpts {
        json,
        quiet,
        ..GlobalOpts::default()
    };

    // Value globals only before the subcommand (documented).
    let mut i = 0;
    while i < rest.len() {
        match rest[i].as_str() {
            "--socket" => {
                let value = rest.get(i + 1).ok_or_else(|| {
                    (
                        opts.clone(),
                        Box::new(Failure {
                            command: "usage".to_string(),
                            code: "usage".to_string(),
                            message: "--socket requires a path".to_string(),
                            exit: EXIT_USAGE,
                            extra: Map::new(),
                            usage: Some(help_text(None).to_string()),
                            stdout: String::new(),
                        }),
                    )
                })?;
                opts.socket = PathBuf::from(value);
                i += 2;
            }
            "--timeout" => {
                let value = rest.get(i + 1).ok_or_else(|| {
                    (
                        opts.clone(),
                        Box::new(Failure::usage("usage", "--timeout requires SECONDS")),
                    )
                })?;
                let secs: u64 = value.parse().map_err(|_| {
                    (
                        opts.clone(),
                        Box::new(Failure::usage(
                            "usage",
                            "invalid --timeout (expected seconds, 1..300)",
                        )),
                    )
                })?;
                if !(1..=300).contains(&secs) {
                    return Err((
                        opts,
                        Box::new(Failure::usage(
                            "usage",
                            "invalid --timeout (expected seconds, 1..300)",
                        )),
                    ));
                }
                opts.timeout = Some(Duration::from_secs(secs));
                i += 2;
            }
            "-h" | "--help" => return Ok((opts, Command::Help(None))),
            "-V" | "--version" => return Ok((opts, Command::Version)),
            "--" => {
                i += 1;
                break;
            }
            _ => break,
        }
    }

    let Some(cmd) = rest.get(i).cloned() else {
        return Err((opts, Box::new(Failure::usage("usage", "missing command"))));
    };
    let cmd_args = &rest[i + 1..];
    match parse_command(&cmd, cmd_args) {
        Ok(command) => Ok((opts, command)),
        Err(failure) => Err((opts, failure)),
    }
}

fn wants_help(args: &[String]) -> bool {
    for token in args {
        if token == "--" {
            return false;
        }
        if token == "-h" || token == "--help" {
            return true;
        }
    }
    false
}

fn parse_command(cmd: &str, args: &[String]) -> Result<Command, Box<Failure>> {
    // Group commands (profile/split/helper) route --help to the
    // subcommand topic themselves.
    if wants_help(args) && !matches!(cmd, "profile" | "split" | "helper") {
        return Ok(Command::Help(Some(cmd.to_string())));
    }
    match cmd {
        "status" => no_args(cmd, args).map(|_| Command::Status),
        "ping" => no_args(cmd, args).map(|_| Command::Ping),
        "stats" => no_args(cmd, args).map(|_| Command::Stats),
        "doctor" => no_args(cmd, args).map(|_| Command::Doctor),
        "disconnect" => no_args(cmd, args).map(|_| Command::Disconnect),
        "version" => no_args(cmd, args).map(|_| Command::Version),
        "connect" => parse_connect(args),
        "check" => parse_check(args),
        "profile" => parse_profile(args),
        "split" => parse_split(args),
        "helper" => parse_helper(args),
        "help" => match args.len() {
            0 => Ok(Command::Help(None)),
            1 => Ok(Command::Help(Some(args[0].clone()))),
            _ => err_usage("help", "help takes at most one command name"),
        },
        other => {
            // Backward compatibility: the former check-only mode was
            // `amnezia-menubar <file.conf>`; a single bare path argument
            // keeps working as `check <path>`.
            if args.is_empty() && !other.starts_with('-') {
                Ok(Command::Check {
                    path: PathBuf::from(other),
                })
            } else if other.starts_with('-') {
                err_usage("usage", format!("unknown option '{other}'"))
            } else {
                err_usage("usage", format!("unknown command '{other}'"))
            }
        }
    }
}

fn err_usage<T>(command: &str, message: impl Into<String>) -> Result<T, Box<Failure>> {
    Err(Box::new(Failure::usage(command, message)))
}

fn no_args(command: &str, args: &[String]) -> Result<(), Box<Failure>> {
    if args.is_empty() {
        Ok(())
    } else {
        err_usage(command, format!("{command} takes no arguments"))
    }
}

/// Tiny cursor over one command's tokens.
struct Cursor<'a> {
    tokens: &'a [String],
    pos: usize,
    positional_only: bool,
}

impl<'a> Cursor<'a> {
    fn new(tokens: &'a [String]) -> Self {
        Self {
            tokens,
            pos: 0,
            positional_only: false,
        }
    }
    fn next(&mut self) -> Option<&'a String> {
        let token = self.tokens.get(self.pos)?;
        self.pos += 1;
        Some(token)
    }
    fn value(&mut self, command: &str, flag: &str) -> Result<String, Box<Failure>> {
        self.next()
            .cloned()
            .ok_or_else(|| Box::new(Failure::usage(command, format!("{flag} requires a value"))))
    }
    fn at_end(&self) -> bool {
        self.pos >= self.tokens.len()
    }
    /// Next token as a flag name, unless `--` was seen or the token is a
    /// plain positional (including a lone `-`, meaning stdin).
    fn flag(&mut self) -> Option<String> {
        if self.positional_only {
            return None;
        }
        let token = self.tokens.get(self.pos)?;
        if token == "--" {
            self.positional_only = true;
            self.pos += 1;
            return self.flag();
        }
        if token.starts_with('-') && token.len() > 1 {
            self.pos += 1;
            Some(token.clone())
        } else {
            None
        }
    }
    fn positional(&mut self) -> Option<String> {
        if self.positional_only {
            return self.next().cloned();
        }
        let token = self.tokens.get(self.pos)?;
        if token.starts_with('-') && token.len() > 1 {
            return None;
        }
        self.pos += 1;
        Some(token.clone())
    }
}

fn parse_connect(args: &[String]) -> Result<Command, Box<Failure>> {
    let command = "connect";
    let mut cur = Cursor::new(args);
    let mut profile: Option<String> = None;
    let mut file: Option<PathBuf> = None;
    let mut allowed: Option<Vec<String>> = None;
    let mut no_dns = false;
    while !cur.at_end() {
        if let Some(flag) = cur.flag() {
            match flag.as_str() {
                "--file" => {
                    if file.is_some() {
                        return err_usage(command, "duplicate --file");
                    }
                    file = Some(PathBuf::from(cur.value(command, "--file")?));
                }
                "--allowed-ips" => {
                    let raw = cur.value(command, "--allowed-ips")?;
                    let list = allowed.get_or_insert_with(Vec::new);
                    for part in raw.split(',') {
                        let part = part.trim();
                        if !part.is_empty() {
                            list.push(part.to_string());
                        }
                    }
                }
                "--no-dns" => no_dns = true,
                other => return err_usage(command, format!("unknown option '{other}'")),
            }
        } else if let Some(token) = cur.positional() {
            if profile.is_some() {
                return err_usage(command, "connect takes at most one PROFILE argument");
            }
            profile = Some(token);
        }
    }
    if profile.is_some() && file.is_some() {
        return err_usage(command, "connect takes either PROFILE or --file, not both");
    }
    Ok(Command::Connect {
        profile,
        file,
        allowed_ips: allowed,
        no_dns,
    })
}

fn parse_check(args: &[String]) -> Result<Command, Box<Failure>> {
    let command = "check";
    let mut cur = Cursor::new(args);
    // Not enforced here: --flag tokens before the path are rejected by
    // positional() returning None, caught below as missing path only for
    // empty input; an unknown flag surfaces as a usage error.
    let mut path: Option<PathBuf> = None;
    while !cur.at_end() {
        if let Some(flag) = cur.flag() {
            return err_usage(command, format!("unknown option '{flag}'"));
        }
        if let Some(token) = cur.positional() {
            if path.is_some() {
                return err_usage(command, "check takes exactly one <path|-> argument");
            }
            path = Some(PathBuf::from(token));
        }
    }
    match path {
        Some(path) => Ok(Command::Check { path }),
        None => err_usage(command, "check requires a <path|-> argument"),
    }
}

fn single_positional(command: &str, args: &[String], what: &str) -> Result<String, Box<Failure>> {
    let mut cur = Cursor::new(args);
    if let Some(flag) = cur.flag() {
        return err_usage(command, format!("unknown option '{flag}'"));
    }
    let Some(value) = cur.positional() else {
        return err_usage(command, format!("{command} requires a {what} argument"));
    };
    if !cur.at_end() {
        return err_usage(
            command,
            format!("{command} takes exactly one {what} argument"),
        );
    }
    Ok(value)
}

fn parse_profile(args: &[String]) -> Result<Command, Box<Failure>> {
    if wants_help(args) && args.len() == 1 {
        return Ok(Command::Help(Some("profile".to_string())));
    }
    let Some(sub) = args.first() else {
        return err_usage(
            "profile",
            "missing profile subcommand (list|add|remove|select)",
        );
    };
    let rest = &args[1..];
    if wants_help(rest) {
        return Ok(Command::Help(Some(format!("profile {sub}"))));
    }
    match sub.as_str() {
        "list" => no_args("profile_list", rest).map(|_| Command::ProfileList),
        "add" => {
            let command = "profile_add";
            let mut cur = Cursor::new(rest);
            let mut name: Option<String> = None;
            let mut file: Option<PathBuf> = None;
            let mut select = true;
            while !cur.at_end() {
                if let Some(flag) = cur.flag() {
                    match flag.as_str() {
                        "--name" => {
                            if name.is_some() {
                                return err_usage(command, "duplicate --name");
                            }
                            name = Some(cur.value(command, "--name")?);
                        }
                        "--file" => {
                            if file.is_some() {
                                return err_usage(command, "duplicate --file");
                            }
                            file = Some(PathBuf::from(cur.value(command, "--file")?));
                        }
                        "--no-select" => select = false,
                        other => return err_usage(command, format!("unknown option '{other}'")),
                    }
                } else if cur.positional().is_some() {
                    return err_usage(
                        command,
                        "profile add takes no positional arguments (use --name/--file)",
                    );
                }
            }
            match file {
                Some(file) => Ok(Command::ProfileAdd { name, file, select }),
                None => err_usage(command, "profile add requires --file <path|->"),
            }
        }
        "remove" => single_positional("profile_remove", rest, "NAME")
            .map(|name| Command::ProfileRemove { name }),
        "select" => single_positional("profile_select", rest, "NAME")
            .map(|name| Command::ProfileSelect { name }),
        other => err_usage("profile", format!("unknown profile subcommand '{other}'")),
    }
}

fn parse_split(args: &[String]) -> Result<Command, Box<Failure>> {
    if wants_help(args) && args.len() == 1 {
        return Ok(Command::Help(Some("split".to_string())));
    }
    let Some(sub) = args.first() else {
        return err_usage(
            "split",
            "missing split subcommand (show|full|custom|exclude)",
        );
    };
    let rest = &args[1..];
    if wants_help(rest) {
        return Ok(Command::Help(Some(format!("split {sub}"))));
    }
    match sub.as_str() {
        "show" => no_args("split_show", rest).map(|_| Command::SplitShow),
        "full" => no_args("split_full", rest).map(|_| Command::SplitFull),
        "custom" => {
            let entries = parse_split_entries(rest, "split_custom", "split custom")?;
            Ok(Command::SplitCustom {
                file: entries.file,
                cidrs: entries.cidrs,
                domains: entries.domains,
            })
        }
        "exclude" => {
            let entries = parse_split_entries(rest, "split_exclude", "split exclude")?;
            Ok(Command::SplitExclude {
                file: entries.file,
                cidrs: entries.cidrs,
                domains: entries.domains,
            })
        }
        other => err_usage("split", format!("unknown split subcommand '{other}'")),
    }
}

struct SplitEntries {
    file: Option<PathBuf>,
    cidrs: Vec<String>,
    domains: Vec<String>,
}

fn parse_split_entries(
    rest: &[String],
    command: &str,
    label: &str,
) -> Result<SplitEntries, Box<Failure>> {
    let mut cur = Cursor::new(rest);
    let mut file: Option<PathBuf> = None;
    let mut cidrs: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    while !cur.at_end() {
        if let Some(flag) = cur.flag() {
            match flag.as_str() {
                "--file" => {
                    if file.is_some() {
                        return err_usage(command, "duplicate --file");
                    }
                    file = Some(PathBuf::from(cur.value(command, "--file")?));
                }
                "--cidr" => {
                    let raw = cur.value(command, "--cidr")?;
                    for part in raw.split(',') {
                        let part = part.trim();
                        if !part.is_empty() {
                            cidrs.push(part.to_string());
                        }
                    }
                }
                "--domain" => {
                    let raw = cur.value(command, "--domain")?;
                    for part in raw.split(',') {
                        let part = part.trim();
                        if !part.is_empty() {
                            domains.push(part.to_string());
                        }
                    }
                }
                other => return err_usage(command, format!("unknown option '{other}'")),
            }
        } else if cur.positional().is_some() {
            return err_usage(
                command,
                format!("{label} takes no positional arguments (use --file/--cidr/--domain)"),
            );
        }
    }
    if file.is_some() && (!cidrs.is_empty() || !domains.is_empty()) {
        return err_usage(
            command,
            format!("{label} takes either --file or --cidr/--domain, not both"),
        );
    }
    if file.is_none() && cidrs.is_empty() && domains.is_empty() {
        return err_usage(
            command,
            format!("{label} requires --file <path>, --cidr <IP[/prefix]> or --domain <name>"),
        );
    }
    Ok(SplitEntries {
        file,
        cidrs,
        domains,
    })
}

fn parse_helper(args: &[String]) -> Result<Command, Box<Failure>> {
    if wants_help(args) && args.len() == 1 {
        return Ok(Command::Help(Some("helper".to_string())));
    }
    let Some(sub) = args.first() else {
        return err_usage("helper", "missing helper subcommand (status|install)");
    };
    let rest = &args[1..];
    if wants_help(rest) {
        return Ok(Command::Help(Some(format!("helper {sub}"))));
    }
    match sub.as_str() {
        "status" => no_args("helper_status", rest).map(|_| Command::HelperStatus),
        "install" => no_args("helper_install", rest).map(|_| Command::HelperInstall),
        other => err_usage("helper", format!("unknown helper subcommand '{other}'")),
    }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

fn load_prefs() -> Prefs {
    prefs::load_prefs_with_status().0
}

fn split_json(split: &SplitPrefs) -> Value {
    match split {
        SplitPrefs::Full => json!({"mode": "full"}),
        SplitPrefs::Custom { cidrs, domains } => {
            json!({"mode": "custom", "cidrs": cidrs, "domains": domains})
        }
        SplitPrefs::Exclude { cidrs, domains } => {
            json!({"mode": "exclude", "cidrs": cidrs, "domains": domains})
        }
    }
}

fn call_failure(command: &str, opts: &GlobalOpts, e: CallError) -> Failure {
    Failure::from_service(command, service::map_call_error(&opts.socket, e))
}

fn execute(opts: &GlobalOpts, command: &Command) -> CmdResult {
    match command {
        Command::Help(topic) => {
            let text = help_text(topic.as_deref());
            Ok((
                json!({"ok": true, "command": "help", "help": text}),
                text.to_string(),
            ))
        }
        Command::Version => Ok((
            json!({"ok": true, "command": "version", "version": VERSION, "binary": "amnezia"}),
            format!("amnezia {VERSION}"),
        )),
        Command::Ping => match helper::ping_at(&opts.socket, opts.fast_timeout()) {
            Ok(()) => Ok((
                json!({"ok": true, "command": "ping", "helper": "reachable"}),
                "ok: helper reachable".to_string(),
            )),
            Err(e) => Err(Box::new(call_failure("ping", opts, e))),
        },
        Command::Status => exec_status(opts),
        Command::Stats => exec_stats(opts),
        Command::Doctor => exec_doctor(opts),
        Command::Connect {
            profile,
            file,
            allowed_ips,
            no_dns,
        } => exec_connect(
            opts,
            profile.as_deref(),
            file.as_deref(),
            allowed_ips.as_deref(),
            *no_dns,
        ),
        Command::Disconnect => match helper::disconnect_at(&opts.socket, opts.slow_timeout()) {
            Ok(()) => Ok((
                json!({"ok": true, "command": "disconnect", "state": "disconnected"}),
                "ok: disconnected".to_string(),
            )),
            Err(e) => Err(Box::new(call_failure("disconnect", opts, e))),
        },
        Command::Check { path } => exec_check(path),
        Command::ProfileList => exec_profile_list(),
        Command::ProfileAdd { name, file, select } => {
            exec_profile_add(opts, name.as_deref(), file, *select)
        }
        Command::ProfileRemove { name } => exec_profile_remove(opts, name),
        Command::ProfileSelect { name } => exec_profile_select(opts, name),
        Command::SplitShow => {
            let prefs = load_prefs();
            let human = split_human(&prefs.split);
            Ok((
                json!({"ok": true, "command": "split_show", "split": split_json(&prefs.split)}),
                human,
            ))
        }
        Command::SplitFull => exec_split_set(opts, SplitPrefs::Full, "split_full"),
        Command::SplitCustom {
            file,
            cidrs,
            domains,
        } => exec_split_custom(opts, file.as_deref(), cidrs, domains),
        Command::SplitExclude {
            file,
            cidrs,
            domains,
        } => exec_split_exclude(opts, file.as_deref(), cidrs, domains),
        Command::HelperStatus => exec_helper_status(opts),
        Command::HelperInstall => exec_helper_install(),
    }
}

fn split_human(split: &SplitPrefs) -> String {
    match split {
        SplitPrefs::Full => "split: full".to_string(),
        SplitPrefs::Custom { cidrs, domains } => split_list_human("split: custom", cidrs, domains),
        SplitPrefs::Exclude { cidrs, domains } => {
            split_list_human("split: exclude (full tunnel except listed)", cidrs, domains)
        }
    }
}

fn split_list_human(label: &str, cidrs: &[String], domains: &[String]) -> String {
    let mut out = format!(
        "{label} ({} addresses, {} domains)",
        cidrs.len(),
        domains.len()
    );
    for cidr in cidrs {
        out.push_str(&format!("\n{cidr}"));
    }
    for domain in domains {
        out.push_str(&format!("\n{domain}"));
    }
    out
}

fn status_payload(value: &Value, prefs: &Prefs) -> (Value, String) {
    let status = helper::parse_status_value(value);
    let iface = value.get("iface").and_then(Value::as_str);
    let obj = json!({
        "ok": true,
        "command": "status",
        "helper": "reachable",
        "state": status.state,
        "iface": iface,
        "rx_bytes": status.rx_bytes,
        "tx_bytes": status.tx_bytes,
        "handshake_age_s": status.handshake_age_s,
        "rx_dropped": status.rx_dropped,
        "eagain_retries": status.eagain_retries,
        "connect_ms": status.connect_ms,
        "route_exec_ms": status.route_exec_ms,
        "profile": prefs.selected,
        "split": split_json(&prefs.split),
    });
    let human = format!(
        "state: {}\niface: {}\nprofile: {}\n{}\nrx_bytes: {}\ntx_bytes: {}\nhandshake_age_s: {}",
        status.state,
        iface.unwrap_or("none"),
        prefs.selected.as_deref().unwrap_or("none"),
        {
            let s = split_human(&prefs.split);
            s.lines().next().unwrap_or("split: full").to_string()
        },
        status.rx_bytes,
        status.tx_bytes,
        status.handshake_age_s,
    );
    (obj, human)
}

fn exec_status(opts: &GlobalOpts) -> CmdResult {
    let prefs = load_prefs();
    match helper::call_once(&opts.socket, &json!({"op": "status"}), opts.fast_timeout()) {
        Ok(value) => {
            let (payload, human) = status_payload(&value, &prefs);
            Ok((payload, human))
        }
        Err(e) => {
            let failure = call_failure("status", opts, e);
            let mut extra = Map::new();
            extra.insert("helper".to_string(), json!("unavailable"));
            extra.insert("profile".to_string(), json!(prefs.selected));
            extra.insert("split".to_string(), split_json(&prefs.split));
            Err(Box::new(failure.with_extra(extra)))
        }
    }
}

fn exec_stats(opts: &GlobalOpts) -> CmdResult {
    match helper::call_once(&opts.socket, &json!({"op": "stats"}), opts.fast_timeout()) {
        Ok(value) => {
            let status = helper::parse_status_value(&value);
            Ok((
                json!({
                    "ok": true,
                    "command": "stats",
                    "rx_bytes": status.rx_bytes,
                    "tx_bytes": status.tx_bytes,
                    "handshake_age_s": status.handshake_age_s,
                    "rx_dropped": status.rx_dropped,
                    "eagain_retries": status.eagain_retries,
                    "connect_ms": status.connect_ms,
                    "route_exec_ms": status.route_exec_ms,
                }),
                format!(
                    "rx_bytes: {}\ntx_bytes: {}\nhandshake_age_s: {}\nrx_dropped: {}\neagain_retries: {}",
                    status.rx_bytes,
                    status.tx_bytes,
                    status.handshake_age_s,
                    status.rx_dropped,
                    status.eagain_retries
                ),
            ))
        }
        Err(e) => Err(Box::new(call_failure("stats", opts, e))),
    }
}

fn exec_doctor(opts: &GlobalOpts) -> CmdResult {
    let prefs = load_prefs();
    let installed = helper::helper_is_installed();
    let ping = helper::ping_at(&opts.socket, opts.fast_timeout());
    let reachable = ping.is_ok();
    let state_value: Option<Value> = if reachable {
        helper::call_once(&opts.socket, &json!({"op": "status"}), opts.fast_timeout()).ok()
    } else {
        None
    };
    let tunnel_state = state_value
        .as_ref()
        .and_then(|v| v.get("state"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let selected_consistent = match &prefs.selected {
        None => true,
        Some(name) => prefs.profiles.iter().any(|p| p == name),
    };

    let mut checks: Vec<Value> = Vec::new();
    let mut all_ok = true;
    let mut push_check = |name: &str, ok: bool, detail: String| {
        if !ok {
            all_ok = false;
        }
        checks.push(json!({"name": name, "ok": ok, "detail": detail}));
    };
    push_check(
        "helper_installed",
        installed,
        if installed {
            "helper artifacts found".to_string()
        } else {
            "helper artifacts not found (run: amnezia helper install)".to_string()
        },
    );
    match &ping {
        Ok(()) => push_check("helper_reachable", true, "helper answered ping".to_string()),
        Err(e) => {
            let mapped = service::map_call_error(&opts.socket, e.clone());
            push_check("helper_reachable", false, mapped.message)
        }
    }
    push_check(
        "selected_profile",
        selected_consistent,
        match &prefs.selected {
            None => "no profile selected".to_string(),
            Some(name) if selected_consistent => format!("selected profile '{name}'"),
            Some(name) => format!("selected profile '{name}' is not in the profile list"),
        },
    );

    let human = checks
        .iter()
        .map(|c| {
            let name = c["name"].as_str().unwrap_or("?");
            let ok = c["ok"].as_bool().unwrap_or(false);
            let detail = c["detail"].as_str().unwrap_or("");
            format!("[{}] {}: {}", if ok { "ok" } else { "fail" }, name, detail)
        })
        .collect::<Vec<_>>()
        .join("\n");

    let mut extra = Map::new();
    extra.insert("checks".to_string(), Value::Array(checks));
    extra.insert("helper".to_string(), json!({"installed": installed, "reachable": reachable, "socket": opts.socket.display().to_string()}));
    extra.insert(
        "state".to_string(),
        tunnel_state
            .clone()
            .map(|s| json!(s))
            .unwrap_or(Value::Null),
    );
    extra.insert("profile".to_string(), json!(prefs.selected));
    extra.insert("split".to_string(), split_json(&prefs.split));

    if all_ok {
        let mut obj = Map::new();
        obj.insert("ok".to_string(), json!(true));
        obj.insert("command".to_string(), json!("doctor"));
        for (k, v) in extra {
            obj.insert(k, v);
        }
        Ok((Value::Object(obj), human))
    } else {
        let (code, exit, message) = if !reachable {
            (
                "helper_unavailable",
                EXIT_HELPER_UNAVAILABLE,
                "doctor: helper is unreachable",
            )
        } else {
            ("doctor_failed", EXIT_FAILED, "doctor: checks failed")
        };
        Err(Box::new(Failure {
            command: "doctor".to_string(),
            code: code.to_string(),
            message: message.to_string(),
            exit,
            extra,
            usage: None,
            stdout: human,
        }))
    }
}

fn exec_connect(
    opts: &GlobalOpts,
    profile: Option<&str>,
    file: Option<&std::path::Path>,
    allowed_override: Option<&[String]>,
    no_dns: bool,
) -> CmdResult {
    let prefs = load_prefs();

    let (display_name, iface) = if let Some(path) = file {
        let (allowed, exclude, apply_dns) =
            service::connect_options_for(&prefs.split, allowed_override, no_dns)
                .map_err(|e| Failure::from_service("connect", e))?;
        // Validate locally first so automation gets config_invalid (exit
        // 4) instead of a generic helper failure; the helper still
        // re-validates authoritatively at its IPC boundary.
        let (name, mut text) = if path.as_os_str() == "-" {
            service::read_config_stdin("stdin")
        } else {
            service::read_config_file(path)
        }
        .map_err(|e| Failure::from_service("connect", e))?;
        if let Err(e) = service::check_config_text(&name, &text) {
            utun_proto::wipe_string(&mut text);
            return err("connect", e);
        }
        let result = service::connect_with_config_bytes(
            text.as_bytes(),
            allowed.as_deref(),
            exclude.as_deref(),
            apply_dns,
            &opts.socket,
            opts.slow_timeout(),
        );
        utun_proto::wipe_string(&mut text);
        let iface = result.map_err(|e| Failure::from_service("connect", e))?;
        (name, iface)
    } else {
        let name = match profile {
            Some(name) => name.to_string(),
            None => match &prefs.selected {
                Some(name) => name.clone(),
                None => {
                    return err(
                        "connect",
                        ServiceError::new(
                            ServiceErrorKind::NoProfileSelected,
                            "no profile selected (import one or pass a profile name)",
                        ),
                    )
                }
            },
        };
        let iface = service::connect_profile_with_options(
            &name,
            &prefs.split,
            allowed_override,
            no_dns,
            &opts.socket,
            opts.slow_timeout(),
        )
        .map_err(|e| Failure::from_service("connect", e))?;
        (name, iface)
    };

    let iface_value = if iface.is_empty() {
        Value::Null
    } else {
        json!(iface)
    };
    Ok((
        json!({
            "ok": true,
            "command": "connect",
            "profile": display_name,
            "iface": iface_value.clone(),
            "state": "connected",
        }),
        format!(
            "ok: connected profile={} iface={}",
            display_name,
            iface_value.as_str().unwrap_or("none")
        ),
    ))
}

fn exec_check(path: &std::path::Path) -> CmdResult {
    let summary =
        service::check_config_path(path).map_err(|e| Failure::from_service("check", e))?;
    let summary_json = json!({
        "profile": summary.profile_name,
        "endpoint": summary.endpoint,
        "mtu": summary.mtu,
        "peers": summary.peer_count,
        "addresses": summary.address_count,
        "dns": summary.dns_count,
        "allowed_ips": summary.allowed_ip_count,
        "has_preshared_key": summary.has_preshared_key,
        "has_header_protection_key": summary.has_header_protection_key,
        "warnings": summary.warnings,
    });
    let mut human = format!(
        "ok: config valid\nprofile: {}\nendpoint: {}\nmtu: {}\npeers: {}\naddresses: {}\ndns: {}\nallowed_ips: {}\npreshared_key: {}\nheader_protection_key: {}",
        summary.profile_name.as_deref().unwrap_or("none"),
        summary.endpoint,
        summary.mtu,
        summary.peer_count,
        summary.address_count,
        summary.dns_count,
        summary.allowed_ip_count,
        if summary.has_preshared_key { "yes" } else { "no" },
        if summary.has_header_protection_key { "yes" } else { "no" },
    );
    for warning in &summary.warnings {
        human.push_str(&format!("\nwarning: {warning}"));
    }
    Ok((
        json!({"ok": true, "command": "check", "summary": summary_json}),
        human,
    ))
}

fn exec_profile_list() -> CmdResult {
    let prefs = load_prefs();
    let human = if prefs.profiles.is_empty() {
        "no profiles imported".to_string()
    } else {
        prefs
            .profiles
            .iter()
            .map(|name| {
                let marker = if prefs.selected.as_deref() == Some(name.as_str()) {
                    "*"
                } else {
                    " "
                };
                format!("{marker} {name}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    Ok((
        json!({
            "ok": true,
            "command": "profile_list",
            "profiles": prefs.profiles,
            "selected": prefs.selected,
        }),
        human,
    ))
}

fn guard_not_active(opts: &GlobalOpts, command: &str, action: &str) -> Result<(), Box<Failure>> {
    if service::tunnel_active(&opts.socket, opts.guard_timeout()) {
        return Err(Box::new(Failure::from_service(
            command,
            ServiceError::new(
                ServiceErrorKind::TunnelActive,
                format!("disconnect first to {action}"),
            ),
        )));
    }
    Ok(())
}

fn exec_profile_add(
    opts: &GlobalOpts,
    name: Option<&str>,
    file: &std::path::Path,
    select: bool,
) -> CmdResult {
    let command = "profile_add";
    if file.as_os_str() == "-" && name.is_none() {
        return Err(Box::new(Failure::usage(
            command,
            "profile add --file - requires --name",
        )));
    }
    guard_not_active(opts, command, "add a profile")?;
    let mut prefs = load_prefs();
    let (stem, mut text) = if file.as_os_str() == "-" {
        service::read_config_stdin(name.unwrap_or("stdin"))
    } else {
        service::read_config_file(file)
    }
    .map_err(|e| Failure::from_service(command, e))?;
    let effective = name.map(str::to_string).unwrap_or(stem);
    let result = service::import_profile(&mut prefs, &effective, &text, select)
        .and_then(|()| service::save_prefs(&prefs));
    utun_proto::wipe_string(&mut text);
    result.map_err(|e| Failure::from_service(command, e))?;
    let is_selected = prefs.selected.as_deref() == Some(effective.as_str());
    Ok((
        json!({
            "ok": true,
            "command": "profile_add",
            "profile": effective,
            "selected": is_selected,
        }),
        format!(
            "ok: profile added '{effective}'{}",
            if is_selected { " (selected)" } else { "" }
        ),
    ))
}

fn exec_profile_remove(opts: &GlobalOpts, name: &str) -> CmdResult {
    let command = "profile_remove";
    guard_not_active(opts, command, "remove a profile")?;
    let mut prefs = load_prefs();
    service::remove_profile(&mut prefs, name)
        .and_then(|()| service::save_prefs(&prefs))
        .map_err(|e| Failure::from_service(command, e))?;
    Ok((
        json!({
            "ok": true,
            "command": "profile_remove",
            "profile": name,
            "selected": prefs.selected,
        }),
        format!("ok: profile removed '{name}'"),
    ))
}

fn exec_profile_select(opts: &GlobalOpts, name: &str) -> CmdResult {
    let command = "profile_select";
    guard_not_active(opts, command, "switch profile")?;
    let mut prefs = load_prefs();
    service::select_profile(&mut prefs, name)
        .and_then(|()| service::save_prefs(&prefs))
        .map_err(|e| Failure::from_service(command, e))?;
    Ok((
        json!({
            "ok": true,
            "command": "profile_select",
            "profile": name,
            "selected": name,
        }),
        format!("ok: selected profile '{name}'"),
    ))
}

fn exec_split_custom(
    opts: &GlobalOpts,
    file: Option<&std::path::Path>,
    cidrs: &[String],
    domains: &[String],
) -> CmdResult {
    exec_split_list(opts, file, cidrs, domains, false)
}

fn exec_split_exclude(
    opts: &GlobalOpts,
    file: Option<&std::path::Path>,
    cidrs: &[String],
    domains: &[String],
) -> CmdResult {
    exec_split_list(opts, file, cidrs, domains, true)
}

fn exec_split_list(
    opts: &GlobalOpts,
    file: Option<&std::path::Path>,
    cidrs: &[String],
    domains: &[String],
    exclude: bool,
) -> CmdResult {
    let command = if exclude {
        "split_exclude"
    } else {
        "split_custom"
    };
    let make = |cidrs: Vec<String>, domains: Vec<String>| {
        if exclude {
            SplitPrefs::Exclude { cidrs, domains }
        } else {
            SplitPrefs::Custom { cidrs, domains }
        }
    };
    let split = match file {
        Some(path) => {
            let read = if exclude {
                service::read_split_file_exclude(path)
            } else {
                service::read_split_file(path)
            };
            read.map_err(|e| Failure::from_service(command, e))?
        }
        None => make(cidrs.to_vec(), domains.to_vec()),
    };
    exec_split_set(opts, split, command)
}

fn exec_split_set(opts: &GlobalOpts, split: SplitPrefs, command: &str) -> CmdResult {
    let mut prefs = load_prefs();
    service::set_split(&mut prefs, split)
        .and_then(|()| service::save_prefs(&prefs))
        .map_err(|e| Failure::from_service(command, e))?;
    let active = service::tunnel_active(&opts.socket, opts.guard_timeout());
    let mut human = format!("ok: {}", split_human_first_line(&prefs.split));
    if active {
        human.push_str("\nnote: tunnel is active; reconnect to apply");
    }
    Ok((
        json!({
            "ok": true,
            "command": command,
            "split": split_json(&prefs.split),
            "tunnel_active": active,
        }),
        human,
    ))
}

fn split_human_first_line(split: &SplitPrefs) -> String {
    match split {
        SplitPrefs::Full => "split set to full".to_string(),
        SplitPrefs::Custom { cidrs, domains } => {
            format!(
                "split set to custom ({} addresses, {} domains)",
                cidrs.len(),
                domains.len()
            )
        }
        SplitPrefs::Exclude { cidrs, domains } => {
            format!(
                "split set to exclude (full tunnel except {} addresses, {} domains)",
                cidrs.len(),
                domains.len()
            )
        }
    }
}

fn exec_helper_status(opts: &GlobalOpts) -> CmdResult {
    let command = "helper_status";
    let installed = helper::helper_is_installed();
    let socket_str = opts.socket.display().to_string();
    let human_lines = |reachable: bool, state: Option<&str>| -> String {
        format!(
            "installed: {}\nreachable: {}\nsocket: {}\nstate: {}",
            if installed { "yes" } else { "no" },
            if reachable { "yes" } else { "no" },
            socket_str,
            state.unwrap_or("unknown")
        )
    };
    if !installed {
        let mut extra = Map::new();
        extra.insert("installed".to_string(), json!(false));
        extra.insert("reachable".to_string(), json!(false));
        extra.insert("socket".to_string(), json!(socket_str));
        return Err(Box::new(Failure {
            command: command.to_string(),
            code: "helper_not_installed".to_string(),
            message: "helper not installed (run: amnezia helper install)".to_string(),
            exit: EXIT_FAILED,
            extra,
            usage: None,
            stdout: human_lines(false, None),
        }));
    }
    match helper::call_once(&opts.socket, &json!({"op": "status"}), opts.fast_timeout()) {
        Ok(value) => {
            let state = value
                .get("state")
                .and_then(Value::as_str)
                .unwrap_or("disconnected");
            Ok((
                json!({
                    "ok": true,
                    "command": "helper_status",
                    "installed": true,
                    "reachable": true,
                    "socket": socket_str,
                    "state": state,
                    "iface": value.get("iface").cloned().unwrap_or(Value::Null),
                }),
                human_lines(true, Some(state)),
            ))
        }
        Err(e) => {
            let failure = call_failure(command, opts, e);
            let mut extra = Map::new();
            extra.insert("installed".to_string(), json!(true));
            extra.insert("reachable".to_string(), json!(false));
            extra.insert("socket".to_string(), json!(socket_str));
            extra.insert("state".to_string(), Value::Null);
            Err(Box::new(
                failure
                    .with_extra(extra)
                    .with_stdout(human_lines(false, None)),
            ))
        }
    }
}

fn exec_helper_install() -> CmdResult {
    install::run_admin_install().map_err(|e| {
        Failure::from_service(
            "helper_install",
            ServiceError::new(ServiceErrorKind::Install, e),
        )
    })?;
    Ok((
        json!({"ok": true, "command": "helper_install", "installed": true}),
        "ok: helper installed".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// Help texts (stable; keep in sync with docs/CLI.md)
// ---------------------------------------------------------------------------

pub fn help_text(topic: Option<&str>) -> &'static str {
    match topic {
        None => TOP_HELP,
        Some("status") => STATUS_HELP,
        Some("ping") => PING_HELP,
        Some("stats") => STATS_HELP,
        Some("doctor") => DOCTOR_HELP,
        Some("connect") => CONNECT_HELP,
        Some("disconnect") => DISCONNECT_HELP,
        Some("check") => CHECK_HELP,
        Some("profile") | Some("profile list") => PROFILE_HELP,
        Some("profile add") => PROFILE_ADD_HELP,
        Some("profile remove") => PROFILE_REMOVE_HELP,
        Some("profile select") => PROFILE_SELECT_HELP,
        Some("split") | Some("split show") => SPLIT_HELP,
        Some("split full") => SPLIT_FULL_HELP,
        Some("split custom") => SPLIT_CUSTOM_HELP,
        Some("split exclude") => SPLIT_EXCLUDE_HELP,
        Some("helper") | Some("helper status") => HELPER_HELP,
        Some("helper install") => HELPER_INSTALL_HELP,
        Some("version") => VERSION_HELP,
        Some("help") => HELP_HELP,
        Some(_) => TOP_HELP,
    }
}

const TOP_HELP: &str = "\
amnezia — AmneziaRust CLI (canonical interface)

Usage:
  amnezia [--json] [--socket PATH] [--timeout SECS] <command> [options]

Commands:
  status                  helper/tunnel/profile status
  ping                    check helper liveness
  stats                   tunnel traffic counters
  doctor                  aggregated diagnostics
  connect [PROFILE]       connect (selected profile by default)
  disconnect              disconnect the tunnel
  check <path|->          validate a .conf file without connecting
  profile list|add|remove|select
  split show|full|custom
  helper status|install
  version
  help [command]

Global options:
  --json                  emit one JSON object (automation contract)
  -q, --quiet             suppress human-readable success output
  --socket PATH           helper socket (default /var/run/amneziars-helper.sock)
  --timeout SECS          per-call IPC timeout in seconds (1..300)
  -h, --help              show help
  -V, --version           show version

Exit codes: 0 ok · 1 operation failed · 2 usage · 3 helper unavailable · 4 invalid input
Full reference: docs/CLI.md";

const STATUS_HELP: &str = "\
amnezia status — report helper reachability, tunnel state, counters,
selected profile and split mode.

Usage: amnezia [--json] status
Exit: 0 helper reachable (any tunnel state) · 3 helper unavailable";

const PING_HELP: &str = "\
amnezia ping — check that the root helper answers.

Usage: amnezia [--json] ping
Exit: 0 reachable · 3 unavailable · 1 other IPC failure";

const STATS_HELP: &str = "\
amnezia stats — tunnel traffic counters (rx/tx bytes, handshake age,
drop/retry and timing counters).

Usage: amnezia [--json] stats";

const DOCTOR_HELP: &str = "\
amnezia doctor — aggregated diagnostics: helper installed, helper
reachable, selected-profile consistency.

Usage: amnezia [--json] doctor
Exit: 0 all checks pass · 1 checks failed · 3 helper unreachable";

const CONNECT_HELP: &str = "\
amnezia connect — connect the tunnel (synchronous; block until applied).

Usage:
  amnezia [--json] connect [PROFILE]
  amnezia [--json] connect --file <path|->
  amnezia [--json] connect [PROFILE] [--allowed-ips CIDR[,CIDR...]] [--no-dns]

Targets: PROFILE name, --file config (validated locally first), or the
selected profile when neither is given. --allowed-ips replaces the
persisted split list for this connection; --no-dns skips DNS changes.
With neither flag the persisted split mode applies (custom split sends
its CIDRs and skips DNS, like the menu bar; exclude split keeps the
full tunnel and bypasses its listed addresses).

Exit: 0 connected · 1 helper rejected (e.g. tunnel_active) ·
3 helper unavailable · 4 invalid config/profile";

const DISCONNECT_HELP: &str = "\
amnezia disconnect — disconnect the tunnel (idempotent).

Usage: amnezia [--json] disconnect";

const CHECK_HELP: &str = "\
amnezia check — validate a .conf file locally and print a sanitized
summary (never key material). '-' reads the config from stdin.

Usage: amnezia [--json] check <path|->
Exit: 0 valid · 4 invalid or unreadable config
Example: amnezia --json check ~/vpn.conf | jq .summary.endpoint";

const PROFILE_HELP: &str = "\
amnezia profile — manage Keychain-stored profiles.

Usage:
  amnezia [--json] profile list
  amnezia [--json] profile add --file <path|-> [--name NAME] [--no-select]
  amnezia [--json] profile remove NAME
  amnezia [--json] profile select NAME

Adding validates the config before storing and selects the new profile
unless --no-select is given. Re-adding an existing name overwrites it.
Add/remove/select require the tunnel to be disconnected. Profile
contents are never printed.";

const PROFILE_ADD_HELP: &str = "\
amnezia profile add — import a .conf file into the Keychain.

Usage: amnezia [--json] profile add --file <path|-> [--name NAME] [--no-select]
--file - reads stdin and requires --name. Default name is the file stem.";

const PROFILE_REMOVE_HELP: &str = "\
amnezia profile remove — delete a profile from the Keychain.

Usage: amnezia [--json] profile remove NAME
Removing the selected profile selects the first remaining one.";

const PROFILE_SELECT_HELP: &str = "\
amnezia profile select — select the profile used by bare `connect`.

Usage: amnezia [--json] profile select NAME";

const SPLIT_HELP: &str = "\
amnezia split — split tunneling (persisted; applies on next connect).

Usage:
  amnezia [--json] split show
  amnezia [--json] split full
  amnezia [--json] split custom --file <path>
  amnezia [--json] split custom --cidr <IP[/prefix]> [--cidr ...]
  amnezia [--json] split custom --domain <name> [--domain ...]
  amnezia [--json] split exclude --file <path>
  amnezia [--json] split exclude --cidr <IP[/prefix]> [--cidr ...]
  amnezia [--json] split exclude --domain <name> [--domain ...]

Lists: one IP, IP/prefix or domain per line (# comments allowed)
in the file, or repeated --cidr/--domain flags (comma-separated values
allowed). Domains are resolved to /32 and /128 routes on each connect.
Custom routes only the listed addresses through the tunnel; exclude
keeps the full tunnel but sends listed addresses outside it.";

const SPLIT_FULL_HELP: &str = "\
amnezia split full — route all traffic through the tunnel (from config).

Usage: amnezia [--json] split full";

const SPLIT_CUSTOM_HELP: &str = "\
amnezia split custom — route only listed addresses through the tunnel.

Usage:
  amnezia [--json] split custom --file <addresses.txt>
  amnezia [--json] split custom --cidr <IP[/prefix]> [--cidr ...]
  amnezia [--json] split custom --domain <name> [--domain ...]";

const SPLIT_EXCLUDE_HELP: &str = "\
amnezia split exclude — full tunnel except listed addresses, which
bypass the tunnel via the original default gateway.

Usage:
  amnezia [--json] split exclude --file <addresses.txt>
  amnezia [--json] split exclude --cidr <IP[/prefix]> [--cidr ...]
  amnezia [--json] split exclude --domain <name> [--domain ...]

Domains are resolved to /32 and /128 bypass routes on each connect;
if a domain cannot be resolved, connect fails without echoing it.";

const HELPER_HELP: &str = "\
amnezia helper — root helper installation and reachability.

Usage:
  amnezia [--json] helper status
  amnezia [--json] helper install

helper install shows the macOS administrator authorization dialog and
requires an interactive user session; it verifies embedded sha256
hashes and the app signature before installing (same trust chain as
the menu bar install action).";

const HELPER_INSTALL_HELP: &str = "\
amnezia helper install — install the root LaunchDaemon helper.

Usage: amnezia [--json] helper install
Shows the macOS admin authorization dialog; fails closed when the
build has no embedded install hashes (rebuild via app/make-app.sh).";

const VERSION_HELP: &str = "\
amnezia version — print the CLI version.

Usage: amnezia [--json] version   (also: --version, -V)";

const HELP_HELP: &str = "\
amnezia help — show help for a command.

Usage: amnezia help [command]   (also: <command> --help)";

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_err(args: Vec<String>) -> Failure {
        *parse(args).unwrap_err().1
    }

    #[test]
    fn parses_global_flags_before_command() {
        let (opts, cmd) = parse(vec![
            "--json".into(),
            "--socket".into(),
            "/tmp/test.sock".into(),
            "--timeout".into(),
            "30".into(),
            "status".into(),
        ])
        .unwrap();
        assert!(opts.json);
        assert_eq!(opts.socket, PathBuf::from("/tmp/test.sock"));
        assert_eq!(opts.timeout, Some(Duration::from_secs(30)));
        assert_eq!(cmd, Command::Status);
    }

    #[test]
    fn boolean_globals_are_accepted_after_command() {
        let (opts, cmd) = parse(vec!["ping".into(), "--json".into(), "-q".into()]).unwrap();
        assert!(opts.json && opts.quiet);
        assert_eq!(cmd, Command::Ping);
    }

    #[test]
    fn legacy_bare_path_is_check() {
        let (_, cmd) = parse(vec!["some/config.conf".into()]).unwrap();
        assert_eq!(
            cmd,
            Command::Check {
                path: PathBuf::from("some/config.conf")
            }
        );
    }

    #[test]
    fn connect_parses_profile_file_and_options() {
        let (_, cmd) = parse(vec![
            "connect".into(),
            "work".into(),
            "--allowed-ips".into(),
            "10.0.0.0/8,192.0.2.1".into(),
            "--allowed-ips".into(),
            "2001:db8::/32".into(),
            "--no-dns".into(),
        ])
        .unwrap();
        assert_eq!(
            cmd,
            Command::Connect {
                profile: Some("work".into()),
                file: None,
                allowed_ips: Some(vec![
                    "10.0.0.0/8".into(),
                    "192.0.2.1".into(),
                    "2001:db8::/32".into()
                ]),
                no_dns: true,
            }
        );
    }

    #[test]
    fn connect_rejects_profile_and_file_together() {
        let err = parse_err(vec![
            "connect".into(),
            "work".into(),
            "--file".into(),
            "x.conf".into(),
        ]);
        assert_eq!(err.exit, EXIT_USAGE);
        assert_eq!(err.code, "usage");
    }

    #[test]
    fn unknown_command_and_bad_timeout_are_usage_errors() {
        // A single bare token is the legacy `check <path>` form.
        assert_eq!(
            parse(vec!["frobnicate".into()]).unwrap().1,
            Command::Check {
                path: PathBuf::from("frobnicate")
            }
        );
        let err = parse_err(vec!["frobnicate".into(), "extra".into()]);
        assert_eq!(err.exit, EXIT_USAGE);
        let err = parse_err(vec!["--timeout".into(), "0".into(), "status".into()]);
        assert_eq!(err.exit, EXIT_USAGE);
        let err = parse_err(vec!["--timeout".into(), "nope".into(), "status".into()]);
        assert_eq!(err.exit, EXIT_USAGE);
    }

    #[test]
    fn help_routing_and_subcommand_parsing() {
        assert_eq!(parse(vec!["--help".into()]).unwrap().1, Command::Help(None));
        assert_eq!(
            parse(vec!["connect".into(), "--help".into()]).unwrap().1,
            Command::Help(Some("connect".into()))
        );
        assert_eq!(
            parse(vec!["help".into(), "profile".into()]).unwrap().1,
            Command::Help(Some("profile".into()))
        );
        assert_eq!(
            parse(vec![
                "profile".into(),
                "add".into(),
                "--file".into(),
                "x.conf".into()
            ])
            .unwrap()
            .1,
            Command::ProfileAdd {
                name: None,
                file: PathBuf::from("x.conf"),
                select: true,
            }
        );
        assert_eq!(
            parse(vec![
                "split".into(),
                "custom".into(),
                "--cidr".into(),
                "10.0.0.1".into(),
                "--domain".into(),
                "Telemost.Yandex.RU,example.com".into(),
            ])
            .unwrap()
            .1,
            Command::SplitCustom {
                file: None,
                cidrs: vec!["10.0.0.1".into()],
                domains: vec!["Telemost.Yandex.RU".into(), "example.com".into()],
            }
        );
        assert_eq!(
            parse(vec![
                "split".into(),
                "exclude".into(),
                "--cidr".into(),
                "10.0.0.1".into(),
                "--domain".into(),
                "Example.COM".into(),
            ])
            .unwrap()
            .1,
            Command::SplitExclude {
                file: None,
                cidrs: vec!["10.0.0.1".into()],
                domains: vec!["Example.COM".into()],
            }
        );
    }

    #[test]
    fn missing_command_is_usage() {
        let err = parse_err(vec![]);
        assert_eq!(err.exit, EXIT_USAGE);
    }

    #[test]
    fn profile_add_stdin_requires_name_at_execution() {
        // Parse succeeds; execution rejects before any IO (testable
        // without touching Keychain/prefs/helper).
        let opts = GlobalOpts::default();
        let cmd = Command::ProfileAdd {
            name: None,
            file: PathBuf::from("-"),
            select: true,
        };
        let err = execute(&opts, &cmd).unwrap_err();
        assert_eq!(err.exit, EXIT_USAGE);
        assert_eq!(err.code, "usage");
    }
}
