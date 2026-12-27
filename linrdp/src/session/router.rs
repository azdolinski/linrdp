//! Routing an authenticated connection to its user's desktop.
//!
//! Where this hooks in matters, and the obvious place does not work.
//!
//! `CredentialValidator` looks right, but the acceptor only fills
//! `AcceptorResult.credentials` outside HYBRID/HYBRID_EX
//! (`ironrdp-acceptor/src/connection.rs`, the `!protocol.intersects(HYBRID…)`
//! guard): under NLA the credentials are consumed by CredSSP and never reach
//! the validator, which is skipped with "no credentials in AcceptorResult".
//!
//! So routing happens in two steps instead. The credential resolver — the
//! SAM lookup CredSSP performs — records the account being authenticated.
//! Then `on_connection_info`, which only fires once the whole acceptor
//! sequence including CredSSP has succeeded, turns that record into a
//! session. The identity therefore comes from the account CredSSP actually
//! verified, never from the X.224 `mstshash` cookie, which is unauthenticated.

use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::Context as _;
use ironrdp_server::{ErrorInfo, ProtocolIndependentCode};

use super::prefs::ClientPrefs;

/// The account CredSSP is authenticating, stashed by the credential resolver
/// for `on_connection_info` to consume once authentication has succeeded.
#[derive(Default)]
pub(crate) struct PendingIdentity {
    inner: Mutex<Option<Identity>>,
}

/// A verified account, and the password it was verified with — `None` when it
/// was an auto-reconnect cookie.
struct Identity {
    user: String,
    password: Option<String>,
}

impl PendingIdentity {
    pub(crate) fn record(&self, user: &str, password: &str) {
        self.set(user, Some(password.to_owned()));
    }

    /// The account an auto-reconnect cookie stands for. The caller verified
    /// the cookie and the account.
    pub(crate) fn record_reconnect(&self, user: &str) {
        self.set(user, None);
    }

    fn set(&self, user: &str, password: Option<String>) {
        *self.inner.lock().unwrap_or_else(|p| p.into_inner()) = Some(Identity {
            user: user.to_owned(),
            password,
        });
    }

    /// Whether an identity was recorded, without consuming it.
    pub(crate) fn peek(&self) -> Option<String> {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|identity| identity.user.clone())
    }

    fn take(&self) -> Option<Identity> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).take()
    }
}

/// Binds this worker to the authenticated user's desktop, then delegates to
/// the session-lifecycle handler underneath.
pub(crate) struct SessionRouter {
    inner: Box<dyn ironrdp_server::ConnectionHandler>,
    pending: Arc<PendingIdentity>,
    state_dir: PathBuf,
    range: RangeInclusive<u16>,
    /// `session.console`: serve the shared screen the configuration names, and
    /// create no per-user session at all.
    console: bool,
    /// `session.fixed_size`: pin every session's screen instead of following the
    /// connecting client.
    fixed_size: Option<(u16, u16)>,
    /// `auth: greeter`: the client sends no credentials, so the server draws
    /// a logon screen and collects them there.
    greeter: bool,
    /// `session.backend`: which kind of desktop a login is served.
    backend: crate::session::backends::BackendChoice,
    /// The client asked for the console session (`mstsc /admin`), as its
    /// Client Cluster Data said. Set in `on_connection_info`.
    console_requested: bool,
    /// How the client wants its desktop to be. Set in `on_connection_info`.
    prefs: ClientPrefs,
    /// The display this worker bound, so the disconnect path can lock it.
    ///
    /// Shared rather than a `Cell`: the logon screen binds from a thread of
    /// its own, and while this was per-handler only `bind_as` ever set it —
    /// so a connection that logged in through the form left `None` here and
    /// `on_disconnected` locked nothing at all. The desktop then stayed
    /// unlocked for the next connection, which is exactly what the lock on
    /// disconnect exists to prevent.
    bound_display: Arc<Mutex<Option<BoundSession>>>,
}

/// The session this worker is serving, once it has one.
#[derive(Debug, Clone)]
pub(crate) struct BoundSession {
    pub(crate) display: u16,
    /// The logind session id (`XDG_SESSION_ID`) the keeper's PAM session was
    /// given, when it had one. `loginctl lock-session` with no argument locks
    /// *this process's* session, and a worker has none — so without the id
    /// there is nothing to point the signal at.
    pub(crate) logind_id: Option<String>,
}

impl SessionRouter {
    pub(crate) fn new(
        inner: Box<dyn ironrdp_server::ConnectionHandler>,
        pending: Arc<PendingIdentity>,
        state_dir: PathBuf,
        range: RangeInclusive<u16>,
        console: bool,
        fixed_size: Option<(u16, u16)>,
        greeter: bool,
        backend: crate::session::backends::BackendChoice,
    ) -> Self {
        Self {
            inner,
            pending,
            state_dir,
            range,
            console,
            fixed_size,
            greeter,
            backend,
            console_requested: false,
            prefs: ClientPrefs::default(),
            bound_display: Arc::new(Mutex::new(None)),
        }
    }

    /// Start the logon screen and hand the session over once it succeeds.
    ///
    /// Returns as soon as the screen is up: the form runs on a thread of its
    /// own so the connection can start streaming it. Nothing of the user's is
    /// reachable until the form accepts — the gate is pointed at an X server
    /// that has no session on it.
    fn show_greeter(&self, client_size: (u16, u16)) -> anyhow::Result<()> {
        let greeter = crate::greeter::Greeter::start(&self.state_dir, self.range.clone(), client_size)?;
        crate::session::gate::bind_greeter(
            greeter.display,
            &greeter.xauthority,
            &greeter.runtime_dir,
            client_size,
        )?;

        let state_dir = self.state_dir.clone();
        let range = self.range.clone();
        let fixed_size = self.fixed_size;
        let backend = self.backend;
        let console_requested = self.console_requested;
        let prefs = self.prefs;
        let bound_display = Arc::clone(&self.bound_display);
        std::thread::Builder::new()
            .name("linrdp-greeter".to_owned())
            .spawn(move || {
                // `greeter` is moved in so its X server lives exactly as long
                // as the form, and is torn down by Drop on every path out.
                let greeter = greeter;
                let (conn, screen) = match crate::session::gate::connect() {
                    Ok(pair) => pair,
                    Err(error) => {
                        tracing::error!(error = format!("{error:#}"), "logon screen: cannot connect to its X server");
                        return;
                    }
                };
                // One shared throttle for the whole form: without it the
                // logon screen accepted guesses as fast as a client could
                // send key events, and on the /etc/shadow fallback path
                // nothing else counts them.
                let throttle = crate::greeter::AttemptThrottle::default();
                let verify = |user: &str, password: &str| {
                    throttle.before_attempt();
                    let accepted = crate::auth::verify_system_password(user, password).unwrap_or(false);
                    throttle.after_attempt(accepted);
                    accepted
                };
                match crate::greeter::run_form(&conn, screen, &verify) {
                    // Exactly the same route to a desktop the other paths
                    // take, policy check and identity check included. Two
                    // copies of this is how the logon screen came to skip the
                    // lock on disconnect.
                    Ok(Some((user, password))) => {
                        if let Err(error) = bind_to_desktop(
                            &Binding {
                                state_dir,
                                range,
                                fixed_size,
                                backend,
                                console_requested,
                                prefs,
                                bound_display,
                            },
                            &user,
                            Some(&password),
                            client_size,
                        ) {
                            // The form is gone and no desktop follows it, so
                            // there is nothing left to show.
                            tracing::error!(error = format!("{:#}", error.why), "logon screen: could not start the session");
                            crate::session::client::disconnect(error.code);
                        }
                    }
                    Ok(None) => tracing::info!("logon screen: the client went away"),
                    Err(error) => tracing::error!(error = format!("{error:#}"), "logon screen failed"),
                }
            })
            .context("spawn the logon screen thread")?;
        Ok(())
    }

    /// Serve the shared screen the configuration names.
    ///
    /// Console mode opens no PAM session and creates no desktop of its own, so
    /// nothing downstream would ever ask whether this account is still allowed
    /// in. It has to be asked here or not at all.
    fn serve_console(&self) -> Result<(), Refusal> {
        let Some(Identity { user, password }) = self.pending.take() else {
            return Err(Refusal::not_allowed(anyhow::anyhow!(
                "no authenticated identity was recorded — refusing rather than serving the shared \
                 desktop to an unidentified client"
            )));
        };
        authorize(&user, password.as_deref()).map_err(Refusal::not_allowed)?;
        crate::session::takeover::claim_console(&self.state_dir)
            .context("could not take the screen over")
            .map_err(Refusal::no_desktop)?;
        // Whose credentials the clipboard's file helper uses. The shared
        // screen belongs to whoever started it; the login does not, and file
        // operations follow the login.
        crate::session::gate::set_console_user(&user);
        tracing::info!(
            user,
            display = %std::env::var("DISPLAY").unwrap_or_default(),
            "console mode — serving the shared display"
        );
        crate::session::client::logged_on(&user, None);
        Ok(())
    }

    /// Resolve or create the session and point this process at it.
    fn bind_session(&self, client_size: (u16, u16)) -> Result<(), Refusal> {
        let Some(Identity { user, password }) = self.pending.take() else {
            return Err(Refusal::not_allowed(anyhow::anyhow!(
                "no authenticated identity recorded — cannot choose a desktop"
            )));
        };
        bind_to_desktop(
            &Binding {
                state_dir: self.state_dir.clone(),
                range: self.range.clone(),
                fixed_size: self.fixed_size,
                backend: self.backend,
                console_requested: self.console_requested,
                prefs: self.prefs,
                bound_display: Arc::clone(&self.bound_display),
            },
            &user,
            password.as_deref(),
            client_size,
        )
    }
}

/// Everything a route to a desktop needs, so there is one of it.
struct Binding {
    state_dir: PathBuf,
    range: RangeInclusive<u16>,
    fixed_size: Option<(u16, u16)>,
    backend: crate::session::backends::BackendChoice,
    console_requested: bool,
    prefs: ClientPrefs,
    bound_display: Arc<Mutex<Option<BoundSession>>>,
}

/// Why a verified login gets no desktop: what the client is told, and what
/// the log is.
#[derive(Debug)]
struct Refusal {
    code: ProtocolIndependentCode,
    why: anyhow::Error,
}

impl Refusal {
    /// The account may not use this server ([MS-RDPBCGR] 3.3.5.7.1.1).
    fn not_allowed(why: anyhow::Error) -> Self {
        Self {
            code: ProtocolIndependentCode::ServerInsufficientPrivileges,
            why,
        }
    }

    /// The account may, but there is no desktop to give it.
    fn no_desktop(why: anyhow::Error) -> Self {
        Self {
            code: ProtocolIndependentCode::ServerDeniedConnection,
            why,
        }
    }

    /// Log it and hand the server what to tell the client.
    ///
    /// The whole chain goes to the log, not just the outermost context: the
    /// cause is the only part that says what actually went wrong.
    fn report(self, what: &str) -> ErrorInfo {
        tracing::error!(error = format!("{:#}", self.why), "{what}");
        ErrorInfo::ProtocolIndependentCode(self.code)
    }
}

/// The one route from a verified account to its desktop.
///
/// Every caller reaches a desktop through here — NLA, the Client Info PDU,
/// the logon screen — so the checks below cannot be true on one path and
/// missing on another, which is how they came to be missing on two.
fn bind_to_desktop(
    binding: &Binding,
    user: &str,
    password: Option<&str>,
    client_size: (u16, u16),
) -> Result<(), Refusal> {
    // The mandatory policy check, before anything of the user's is reachable.
    // NLA verified the password against the copy in linrdp's own SAM, and
    // attaching to a session that is already running opens no PAM session at
    // all — so without this, an account locked or expired since that copy was
    // taken still got its desktop back with the old password.
    authorize(user, password).map_err(Refusal::not_allowed)?;

    // Which kind of desktop this account gets. Decided per login, not per
    // process: on one machine one account may be logged in to GNOME and the
    // next one not, and each gets the case that fits it.
    let login = crate::session::backends::Login {
        user,
        password,
        client_size,
        fixed_size: binding.fixed_size,
        state_dir: &binding.state_dir,
        range: binding.range.clone(),
        bound: &binding.bound_display,
    };
    let (case, bind) = crate::session::backends::choose(
        crate::session::backends::REGISTRY,
        binding.backend,
        binding.console_requested,
        |case| case.probe(&login),
    )
    .map_err(|reason| Refusal::no_desktop(anyhow::anyhow!("no desktop for {user}: {reason}")))?;
    tracing::info!(user, backend = case.describe(), case = case.id(), "desktop case chosen");
    bind(&login).map_err(Refusal::no_desktop)?;

    // The session linrdp keeps for this account, if that is what it got: the
    // console's own desktop has no record, and nothing of ours to watch,
    // resume or set up.
    let bound = binding.bound_display.lock().unwrap_or_else(|p| p.into_inner()).clone();
    let record = bound.and_then(|bound| crate::session::registry::read_one(&binding.state_dir, bound.display));
    let logon_id = record
        .as_ref()
        .and_then(|_| crate::session::privilege::lookup_user(user).ok())
        .map(|ids| ids.uid);
    if let Some(record) = record {
        crate::session::prefs::apply(&record, binding.prefs);
        crate::session::client::watch(&binding.state_dir, record, Arc::clone(&binding.bound_display));
    }
    crate::session::client::logged_on(user, logon_id);
    Ok(())
}

/// The account policy check every route to a desktop makes, for however the
/// account was verified.
fn authorize(user: &str, password: Option<&str>) -> anyhow::Result<()> {
    match password {
        Some(password) => crate::auth::authorize_for_desktop(user, password),
        None => crate::auth::authorize_reconnect(user),
    }
}

impl ironrdp_server::ConnectionHandler for SessionRouter {
    fn on_accept(&mut self, peer: core::net::SocketAddr) -> bool {
        self.inner.on_accept(peer)
    }

    /// Refusing beats falling back: a user whose session cannot start must not
    /// silently land on the shared desktop, so every failure here is an `Err`
    /// and the server closes the connection.
    fn on_connection_info(&mut self, info: &ironrdp_server::ConnectionInfo) -> Result<(), ErrorInfo> {
        self.console_requested = info.requests_console();
        self.prefs = ClientPrefs {
            keyboard_layout: info.keyboard_layout,
            scale_percent: info.desktop_scale_factor,
        };
        tracing::info!(
            keyboard_layout = format!("{:#010x}", info.keyboard_layout),
            scale_percent = info.desktop_scale_factor,
            "client preferences"
        );
        if let Some(cluster) = &info.client_cluster {
            tracing::info!(
                flags = format!("{:#x}", cluster.flags.bits()),
                redirected_session_id = cluster.redirected_session_id,
                console_requested = self.console_requested,
                "client cluster data"
            );
        }
        let size = (info.desktop_size.width, info.desktop_size.height);
        if self.console {
            self.serve_console()
                .map_err(|refusal| refusal.report("console mode: refusing this login"))?;
        } else if self.greeter && self.pending.peek().is_none() {
            // A client that already sent credentials the validator verified
            // does not need to type them again; this one has yet to.
            self.show_greeter(size)
                .map_err(|error| Refusal::no_desktop(error).report("could not show the logon screen"))?;
        } else {
            self.bind_session(size)
                .map_err(|refusal| refusal.report("could not bind this connection to a desktop"))?;
        }
        self.inner.on_connection_info(info)
    }

    fn on_disconnected(
        &mut self,
        peer: core::net::SocketAddr,
        duration: core::time::Duration,
        error: Option<&ironrdp_server::ServerError>,
    ) -> ironrdp_server::PostConnectionAction {
        // Lock on the way out. A desktop whose client is gone must not be
        // walked into by the next connection, which is the whole point of
        // sessions that outlive their connections.
        // A desktop served through its compositor goes back behind its own
        // lock screen, if linrdp took it down for this login.
        #[cfg(feature = "wayland")]
        if let Some(desktop) = crate::wayland::compositor::active() {
            desktop.relock();
        }
        let bound = self.bound_display.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(bound) = bound {
            if let Err(error) =
                crate::session::lock(&self.state_dir, bound.display, bound.logind_id.as_deref())
            {
                tracing::error!(display = bound.display, %error, "could not lock the session on disconnect");
            } else {
                tracing::info!(display = bound.display, "session locked on disconnect");
            }
        }
        self.inner.on_disconnected(peer, duration, error)
    }
}
