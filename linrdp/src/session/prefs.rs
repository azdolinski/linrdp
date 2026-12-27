//! The client's keyboard layout and display scale, brought to its X session.
//!
//! Windows gives a remote session the client's keyboard layout and scale at
//! every connect. Here the session's own settings come first: they were made
//! on purpose, in the desktop's settings dialog, and must survive the next
//! connection. So a setting is changed only while it is the X server's default
//! or the one linrdp itself made last, which is remembered on the root window.
//!
//! A GNOME session keeps both in its own settings and is left alone.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{AtomEnum, ConnectionExt as _, PropMode};
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;

use super::privilege::{UserIds, lookup_user};
use super::registry::SessionRecord;

/// What a connecting client says about itself in its Client Core Data
/// ([MS-RDPBCGR] 2.2.1.3.2).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ClientPrefs {
    /// The active input locale identifier, 0 when unknown.
    pub(crate) keyboard_layout: u32,
    /// How much larger than 96 dpi the client draws, in percent.
    pub(crate) scale_percent: Option<u32>,
}

/// What [`apply`] last worked on, for a scale that changes mid-connection.
static SESSION: Mutex<Option<SessionRecord>> = Mutex::new(None);

/// One change of the session's settings at a time.
static APPLYING: Mutex<()> = Mutex::new(());

/// How long a desktop that is only starting gets to bring its settings
/// daemon up.
const SETTINGS_DAEMON_WAIT: Duration = Duration::from_secs(20);
/// How long a desktop of any kind gets to show what it is.
const DESKTOP_START_WAIT: Duration = Duration::from_secs(3);

const HELPER_TIMEOUT: Duration = Duration::from_secs(5);

const KEYBOARD_MARK: &str = "_LINRDP_KEYBOARD";
const DPI_MARK: &str = "_LINRDP_DPI";

/// Bring the client's preferences to its session. Returns at once: nothing
/// here is worth keeping the client waiting for its desktop.
pub(crate) fn apply(session: &SessionRecord, prefs: ClientPrefs) {
    if session.backend != super::backends::x11::ID {
        return;
    }
    *SESSION.lock().unwrap_or_else(|p| p.into_inner()) = Some(session.clone());
    in_background(session.clone(), prefs);
}

/// The client moved to a monitor with another scale ([MS-RDPEDISP]
/// 2.2.2.2.1).
pub(crate) fn scale_changed(percent: u32) {
    let session = SESSION.lock().unwrap_or_else(|p| p.into_inner()).clone();
    if let Some(session) = session {
        in_background(
            session,
            ClientPrefs {
                keyboard_layout: 0,
                scale_percent: Some(percent),
            },
        );
    }
}

fn in_background(session: SessionRecord, prefs: ClientPrefs) {
    let spawned = std::thread::Builder::new().name("linrdp-prefs".to_owned()).spawn(move || {
        let _one_at_a_time = APPLYING.lock().unwrap_or_else(|p| p.into_inner());
        let desktop = match Desktop::open(&session) {
            Ok(desktop) => desktop,
            Err(error) => {
                tracing::warn!(error = format!("{error:#}"), "the client's keyboard and scale are not applied");
                return;
            }
        };
        if let Err(error) = desktop.set_keyboard(prefs.keyboard_layout) {
            tracing::warn!(error = format!("{error:#}"), "the client's keyboard layout is not applied");
        }
        if let Some(percent) = prefs.scale_percent
            && let Err(error) = desktop.set_scale(percent)
        {
            tracing::warn!(error = format!("{error:#}"), "the client's display scale is not applied");
        }
    });
    if let Err(error) = spawned {
        tracing::warn!(%error, "the client's keyboard and scale are not applied");
    }
}

/// One X session, and what is needed to run a program in it as its user.
struct Desktop {
    conn: RustConnection,
    root: u32,
    ids: UserIds,
    env: Vec<(String, String)>,
    display: u16,
}

impl Desktop {
    fn open(session: &SessionRecord) -> anyhow::Result<Self> {
        let (conn, screen) = super::gate::connect()?;
        let root = conn.setup().roots.get(screen).context("no X screen")?.root;
        let ids = lookup_user(&session.user)?;
        let env = super::keeper::session_env(session, &ids);
        Ok(Self {
            conn,
            root,
            ids,
            env,
            display: session.display,
        })
    }

    fn set_keyboard(&self, layout: u32) -> anyhow::Result<()> {
        let Some(wanted) = xkb_layout(layout) else {
            if layout != 0 {
                tracing::debug!(layout = format!("{layout:#010x}"), "no XKB layout known for the client's keyboard");
            }
            return Ok(());
        };
        let current = self.keyboard()?;
        let ours = self.mark(KEYBOARD_MARK)?;
        if current == wanted || !may_change(&current, ours.as_deref(), &Xkb::parse("us").to_string_key()) {
            tracing::debug!(current = %current, wanted = %wanted, "keyboard layout left as it is");
            return Ok(());
        }
        let xkb = Xkb::from_key(&wanted);
        // An empty -option first: options add up otherwise.
        self.run("setxkbmap", &["-layout", &xkb.layout, "-variant", &xkb.variant, "-option", "", "-option", &xkb.options], &[])?;
        // As the server has it now, which is what the next connect compares.
        self.set_mark(KEYBOARD_MARK, &self.keyboard()?)?;
        tracing::info!(from = %current, to = %wanted, "keyboard layout set to the client's");
        Ok(())
    }

    /// The layout, variant and options the server was last given.
    fn keyboard(&self) -> anyhow::Result<String> {
        let names = self.property("_XKB_RULES_NAMES")?.unwrap_or_default();
        // rules, model, layout, variant, options, each ending in a NUL.
        let fields: Vec<&str> = names.split('\0').collect();
        let field = |index: usize| fields.get(index).copied().unwrap_or_default();
        Ok(Xkb::key(field(2), field(3), field(4)))
    }

    fn set_scale(&self, percent: u32) -> anyhow::Result<()> {
        let wanted = (percent * 96 / 100).to_string();
        let ours = self.mark(DPI_MARK)?;
        // Nothing to undo, and 96 is what everything starts at.
        if percent == 100 && ours.is_none() {
            return Ok(());
        }

        // XFCE's settings daemon owns the resource database too, so with one
        // running its own setting is the one to change.
        // A new session's desktop is only starting now: its daemon would
        // come up later and put its own value over ours.
        let started = Instant::now();
        let bus = loop {
            if let Some(bus) = self.xfce_bus() {
                break Some(bus);
            }
            let patience = if self.is_xfce() { SETTINGS_DAEMON_WAIT } else { DESKTOP_START_WAIT };
            if started.elapsed() >= patience {
                break None;
            }
            std::thread::sleep(Duration::from_millis(500));
        };
        let current = match &bus {
            Some(bus) => self
                .run("xfconf-query", &["-c", "xsettings", "-p", "/Xft/DPI"], &[bus])
                .unwrap_or_default()
                .trim()
                .to_owned(),
            None => self.property("RESOURCE_MANAGER")?.and_then(|db| xft_dpi(&db)).unwrap_or_default(),
        };
        // XFCE writes "use the screen's" as -1.
        let untouched = matches!(current.as_str(), "" | "-1" | "0" | "96");
        let default = if untouched { current.as_str() } else { "96" };
        // No value at all is nobody's choice, whatever linrdp set before.
        let unset = matches!(current.as_str(), "" | "-1");
        if current == wanted || !(unset || may_change(&current, ours.as_deref(), default)) {
            tracing::debug!(current, wanted, "display scale left as it is");
            return Ok(());
        }
        match &bus {
            Some(bus) => {
                self.run("xfconf-query", &["-c", "xsettings", "-p", "/Xft/DPI", "-n", "-t", "int", "-s", &wanted], &[bus])?;
            }
            None => self.set_xft_dpi(&wanted)?,
        }
        self.set_mark(DPI_MARK, &wanted)?;
        tracing::info!(percent, dpi = wanted, "display scale set to the client's");
        Ok(())
    }

    /// Set `Xft.dpi` in the X resource database, which toolkits read when an
    /// application starts.
    fn set_xft_dpi(&self, dpi: &str) -> anyhow::Result<()> {
        let mut database: String = self
            .property("RESOURCE_MANAGER")?
            .unwrap_or_default()
            .lines()
            .filter(|line| !line.starts_with("Xft.dpi:"))
            .map(|line| format!("{line}\n"))
            .collect();
        database.push_str(&format!("Xft.dpi:\t{dpi}\n"));
        self.set_property("RESOURCE_MANAGER", &database)
    }

    /// Whether the desktop on this display is XFCE, or is about to be: its
    /// launcher (`dbus-launch … xfce4-session`) names it before it runs.
    fn is_xfce(&self) -> bool {
        self.find_process(|path| {
            std::fs::read(path.join("cmdline")).is_ok_and(|cmdline| {
                cmdline
                    .split(|byte| *byte == 0)
                    .any(|arg| arg.ends_with(b"xfce4-session") || arg.ends_with(b"startxfce4"))
            })
        })
        .is_some()
    }

    /// The session bus XFCE's settings are on, once its settings daemon runs.
    fn xfce_bus(&self) -> Option<(String, String)> {
        let environment = self.find_process(|path| {
            std::fs::read_to_string(path.join("comm")).is_ok_and(|comm| comm.trim_end() == "xfsettingsd")
        })?;
        variable(&environment, "DBUS_SESSION_BUS_ADDRESS")
            .map(|address| ("DBUS_SESSION_BUS_ADDRESS".to_owned(), address.to_owned()))
    }

    /// The environment of this user's process on this display that `is_it`
    /// recognises by its `/proc` directory.
    fn find_process(&self, is_it: impl Fn(&Path) -> bool) -> Option<Vec<u8>> {
        use std::os::unix::fs::MetadataExt as _;

        std::fs::read_dir("/proc").ok()?.filter_map(Result::ok).find_map(|entry| {
            let path = entry.path();
            if entry.metadata().ok()?.uid() != self.ids.uid {
                return None;
            }
            if !is_it(&path) {
                return None;
            }
            let environment = std::fs::read(path.join("environ")).ok()?;
            on_display(variable(&environment, "DISPLAY")?, self.display).then_some(environment)
        })
    }

    /// Run a program in the session as its user and return what it printed.
    fn run(&self, program: &str, args: &[&str], env: &[&(String, String)]) -> anyhow::Result<String> {
        use std::io::Read as _;
        use std::os::unix::process::CommandExt as _;

        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .envs(self.env.iter().map(|(k, v)| (k, v)))
            .envs(env.iter().map(|(k, v)| (k, v)))
            .current_dir(Path::new("/"))
            // As root this drops the supplementary groups as well.
            .gid(self.ids.gid)
            .uid(self.ids.uid)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("start {program}"))?;
        let deadline = Instant::now() + HELPER_TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait().with_context(|| format!("wait for {program}"))? {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                anyhow::bail!("{program} did not finish in {HELPER_TIMEOUT:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        anyhow::ensure!(status.success(), "{program} failed ({status})");
        let mut output = String::new();
        if let Some(mut stdout) = child.stdout.take() {
            // A line or two, so it cannot have filled the pipe above.
            let _ = stdout.read_to_string(&mut output);
        }
        Ok(output)
    }

    fn mark(&self, name: &str) -> anyhow::Result<Option<String>> {
        self.property(name)
    }

    fn set_mark(&self, name: &str, value: &str) -> anyhow::Result<()> {
        self.set_property(name, value)
    }

    fn property(&self, name: &str) -> anyhow::Result<Option<String>> {
        let atom = self.conn.intern_atom(false, name.as_bytes())?.reply()?.atom;
        let reply = self
            .conn
            .get_property(false, self.root, atom, AtomEnum::STRING, 0, 1 << 16)?
            .reply()?;
        Ok((reply.type_ != 0).then(|| String::from_utf8_lossy(&reply.value).into_owned()))
    }

    fn set_property(&self, name: &str, value: &str) -> anyhow::Result<()> {
        let atom = self.conn.intern_atom(false, name.as_bytes())?.reply()?.atom;
        self.conn
            .change_property8(PropMode::REPLACE, self.root, atom, AtomEnum::STRING, value.as_bytes())?
            .check()?;
        Ok(())
    }
}

/// Whether a setting is linrdp's to change: nobody touched the default, or it
/// still is what linrdp made it. `ours` is what linrdp made it, if it did.
fn may_change(current: &str, ours: Option<&str>, default: &str) -> bool {
    current == ours.unwrap_or(default)
}

fn variable<'a>(environment: &'a [u8], name: &str) -> Option<&'a str> {
    environment.split(|byte| *byte == 0).find_map(|entry| {
        core::str::from_utf8(entry)
            .ok()?
            .strip_prefix(name)?
            .strip_prefix('=')
    })
}

/// Whether `$DISPLAY` names display `number`, with or without a screen.
fn on_display(value: &str, number: u16) -> bool {
    value
        .strip_prefix(':')
        .and_then(|rest| rest.split('.').next())
        .is_some_and(|rest| rest == number.to_string())
}

fn xft_dpi(database: &str) -> Option<String> {
    database
        .lines()
        .find_map(|line| line.strip_prefix("Xft.dpi:"))
        .map(|value| value.trim().to_owned())
}

/// An XKB layout, variant and options.
#[derive(Debug, PartialEq, Eq)]
struct Xkb {
    layout: String,
    variant: String,
    options: String,
}

impl Xkb {
    /// `layout` or `layout(variant)`. A layout without Latin letters gets the
    /// US one beside it, switched with Alt+Shift as on Windows: without it no
    /// command, path or address could be typed.
    fn parse(name: &str) -> Self {
        let (layout, variant) = match name.split_once('(') {
            Some((layout, variant)) => (layout, variant.trim_end_matches(')')),
            None => (name, ""),
        };
        if NOT_LATIN.contains(&layout) && variant != "latin" {
            Self {
                layout: format!("{layout},us"),
                variant: if variant.is_empty() { String::new() } else { format!("{variant},") },
                options: "grp:alt_shift_toggle".to_owned(),
            }
        } else {
            Self {
                layout: layout.to_owned(),
                variant: variant.to_owned(),
                options: String::new(),
            }
        }
    }

    fn key(layout: &str, variant: &str, options: &str) -> String {
        format!("{layout}|{variant}|{options}")
    }

    fn to_string_key(&self) -> String {
        Self::key(&self.layout, &self.variant, &self.options)
    }

    fn from_key(key: &str) -> Self {
        let mut fields = key.splitn(3, '|').map(str::to_owned);
        let mut next = || fields.next().unwrap_or_default();
        Self {
            layout: next(),
            variant: next(),
            options: next(),
        }
    }
}

/// The XKB layout for a Windows input locale identifier, as a key.
fn xkb_layout(identifier: u32) -> Option<String> {
    let name = |id: u32| LAYOUTS.iter().find(|(known, _)| *known == id).map(|(_, name)| *name);
    // The high word picks a variant of the language's layout; one not listed
    // is still better served by the language than by nothing. An IME
    // (0xE0..) is the language's too.
    name(identifier)
        .or_else(|| name(identifier & 0xFFFF))
        .map(|name| Xkb::parse(name).to_string_key())
}

const NOT_LATIN: &[&str] = &[
    "am", "ara", "bg", "by", "ge", "gr", "il", "in", "ir", "kz", "mk", "mn", "rs", "ru", "th", "ua",
];

/// Windows keyboard layouts, from the identifiers in "Windows Language Code
/// Identifiers" and "Keyboard Identifiers and Input Method Editors".
const LAYOUTS: &[(u32, &str)] = &[
    (0x0401, "ara"),
    (0x0402, "bg"),
    (0x0403, "es(cat)"),
    (0x0404, "us"), // Chinese is typed through an IME on a US keyboard.
    (0x0405, "cz"),
    (0x0001_0405, "cz(qwerty)"),
    (0x0406, "dk"),
    (0x0407, "de"),
    (0x0408, "gr"),
    (0x0409, "us"),
    (0x0001_0409, "us(dvorak)"),
    (0x0002_0409, "us(intl)"),
    (0x0003_0409, "us(dvorak-l)"),
    (0x0004_0409, "us(dvorak-r)"),
    (0x040A, "es"),
    (0x040B, "fi"),
    (0x040C, "fr"),
    (0x040D, "il"),
    (0x040E, "hu"),
    (0x040F, "is"),
    (0x0410, "it"),
    (0x0411, "jp"),
    (0x0412, "kr"),
    (0x0413, "nl"),
    (0x0414, "no"),
    (0x0415, "pl"),
    (0x0001_0415, "pl(qwertz)"),
    (0x0416, "br"),
    (0x0418, "ro"),
    (0x0419, "ru"),
    (0x0001_0419, "ru(typewriter)"),
    (0x041A, "hr"),
    (0x041B, "sk"),
    (0x0001_041B, "sk(qwerty)"),
    (0x041C, "al"),
    (0x041D, "se"),
    (0x041E, "th"),
    (0x041F, "tr"),
    (0x0001_041F, "tr(f)"),
    (0x0422, "ua"),
    (0x0423, "by"),
    (0x0424, "si"),
    (0x0425, "ee"),
    (0x0426, "lv"),
    (0x0427, "lt"),
    (0x0429, "ir"),
    (0x042A, "vn"),
    (0x042B, "am"),
    (0x042C, "az"),
    (0x042F, "mk"),
    (0x0437, "ge"),
    (0x0439, "in"),
    (0x043F, "kz"),
    (0x0450, "mn"),
    (0x0804, "us"),
    (0x0807, "ch"),
    (0x0809, "gb"),
    (0x080A, "latam"),
    (0x080C, "be"),
    (0x0813, "be"),
    (0x0816, "pt"),
    (0x081A, "rs(latin)"),
    (0x083B, "se"),
    (0x0C04, "us"),
    (0x0C07, "at"),
    (0x0C09, "us"),
    (0x0C0A, "es"),
    (0x0C0C, "ca"),
    (0x0C1A, "rs"),
    (0x1004, "us"),
    (0x1009, "ca"),
    (0x0001_1009, "ca(multix)"),
    (0x100C, "ch(fr)"),
    (0x1404, "us"),
    (0x1809, "ie"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_layouts_become_xkb_ones() {
        assert_eq!(xkb_layout(0x0415).as_deref(), Some("pl||"));
        assert_eq!(xkb_layout(0x0001_0415).as_deref(), Some("pl|qwertz|"));
        assert_eq!(xkb_layout(0x0419).as_deref(), Some("ru,us||grp:alt_shift_toggle"));
        assert_eq!(xkb_layout(0x0F00_0415).as_deref(), Some("pl||"), "an unlisted variant");
        assert_eq!(xkb_layout(0), None);
        assert_eq!(xkb_layout(0x7FFF), None);
    }

    /// A Serbian Latin keyboard is not Cyrillic, although both are `rs`.
    #[test]
    fn a_latin_variant_needs_no_second_layout() {
        assert_eq!(xkb_layout(0x081A).as_deref(), Some("rs|latin|"));
    }

    /// Every layout named above exists where xkeyboard-config is installed.
    #[test]
    fn every_layout_exists() {
        let symbols = Path::new("/usr/share/X11/xkb/symbols");
        if !symbols.is_dir() {
            return;
        }
        for (id, name) in LAYOUTS {
            let (layout, variant) = name.split_once('(').unwrap_or((name, ""));
            let body = std::fs::read_to_string(symbols.join(layout)).unwrap_or_default();
            assert!(!body.is_empty(), "{id:#x}: no layout {layout}");
            let variant = variant.trim_end_matches(')');
            assert!(
                variant.is_empty() || body.contains(&format!("xkb_symbols \"{variant}\"")),
                "{id:#x}: no variant {variant} of {layout}"
            );
        }
    }

    #[test]
    fn only_an_untouched_setting_is_changed() {
        assert!(may_change("us||", None, "us||"), "the server's default");
        assert!(may_change("pl||", Some("pl||"), "us||"), "what linrdp set");
        assert!(!may_change("de||", None, "us||"), "chosen in the session");
        assert!(!may_change("us||", Some("pl||"), "us||"), "changed back on purpose");
    }

    #[test]
    fn a_display_is_recognised_with_or_without_its_screen() {
        assert!(on_display(":11", 11));
        assert!(on_display(":11.0", 11));
        assert!(!on_display(":110", 11));
        assert!(!on_display("localhost:11", 11));
    }

    #[test]
    fn a_variable_is_read_from_an_environment() {
        let environment = b"DISPLAY=:11\0DISPLAYX=no\0HOME=/home/ala\0";
        assert_eq!(variable(environment, "DISPLAY"), Some(":11"));
        assert_eq!(variable(environment, "HOME"), Some("/home/ala"));
        assert_eq!(variable(environment, "PATH"), None);
    }

    /// Against a real X server: set, followed, and left alone once changed.
    #[test]
    fn the_session_follows_the_client_until_its_user_decides() {
        let Some(server) = crate::input::tests::Xvfb::start("640x480x24") else { return };
        let (conn, screen) = server.connect();
        let root = conn.setup().roots[screen].root;
        // SAFETY: plain getters.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let desktop = Desktop {
            conn,
            root,
            ids: UserIds { uid, gid, name: String::new(), home: "/".to_owned() },
            env: vec![
                ("DISPLAY".to_owned(), server.name().to_owned()),
                ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ],
            display: server.name()[1..].parse().expect("number"),
        };
        if desktop.keyboard().expect("keyboard") != "us||" || !super::super::detect::program_exists("setxkbmap") {
            return;
        }
        desktop.set_keyboard(0x0415).expect("pl");
        assert_eq!(desktop.keyboard().expect("keyboard"), "pl||");
        desktop.set_keyboard(0x0419).expect("ru");
        assert_eq!(desktop.keyboard().expect("keyboard"), "ru,us||grp:alt_shift_toggle");
        desktop.set_keyboard(0x0407).expect("de");
        assert_eq!(desktop.keyboard().expect("keyboard"), "de||", "the options go too");
        desktop.run("setxkbmap", &["-layout", "us"], &[]).expect("the user's choice");
        desktop.set_keyboard(0x0415).expect("left alone");
        assert_eq!(desktop.keyboard().expect("keyboard"), "us||");

        let dpi = || xft_dpi(&desktop.property("RESOURCE_MANAGER").expect("read").unwrap_or_default());
        desktop.set_scale(100).expect("nothing to do");
        assert_eq!(dpi(), None);
        desktop.set_scale(150).expect("150%");
        assert_eq!(dpi().as_deref(), Some("144"));
        desktop.set_scale(100).expect("back to 100%");
        assert_eq!(dpi().as_deref(), Some("96"));
        desktop.set_xft_dpi("120").expect("the user's choice");
        desktop.set_scale(200).expect("left alone");
        assert_eq!(dpi().as_deref(), Some("120"));
    }
}
