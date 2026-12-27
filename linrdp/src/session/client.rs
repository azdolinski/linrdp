//! What the session tells the client's connection.
//!
//! A worker serves one connection, so there is one of it to speak to, and the
//! things worth saying come from threads that have no other way to it: the
//! logon screen, the watch on the session's processes, the compositor's bus.
//! Like the gate, this is a process-wide cell that is set once.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use ironrdp_server::{ErrorInfo, ProtocolIndependentCode, ServerEvent};
use tokio::sync::mpsc::UnboundedSender;

use super::registry::{self, SessionRecord};
use super::router::BoundSession;

static CONNECTION: OnceLock<UnboundedSender<ServerEvent>> = OnceLock::new();

/// How long the connection gets to tell its client and close. A client whose
/// link is dead can hold it in a write for much longer, and there is nothing
/// left to serve.
const GOODBYE: Duration = Duration::from_secs(5);

/// How often the session's processes are looked at. A logout shows up on the
/// client this much later at worst.
const WATCH_EVERY: Duration = Duration::from_millis(500);

/// Name the connection this process serves. Before anything can use it.
pub(crate) fn set_connection(events: UnboundedSender<ServerEvent>) {
    let _ = CONNECTION.set(events);
}

fn send(event: ServerEvent) {
    if let Some(connection) = CONNECTION.get() {
        // The receiver goes away with the connection, and then nobody is
        // left to be told.
        let _ = connection.send(event);
    }
}

/// `user` is logged on and looking at their desktop. `logon_id` is what an
/// auto-reconnect cookie would resume, for a desktop that can be resumed.
pub(crate) fn logged_on(user: &str, logon_id: Option<u32>) {
    send(ServerEvent::LoggedOn {
        user: user.to_owned(),
        logon_id,
    });
}

/// End the connection, giving the client `reason`.
pub(crate) fn disconnect(reason: ProtocolIndependentCode) {
    send(ServerEvent::Disconnect(ErrorInfo::ProtocolIndependentCode(reason)));
    let spawned = std::thread::Builder::new().name("linrdp-goodbye".to_owned()).spawn(|| {
        std::thread::sleep(GOODBYE);
        tracing::warn!("the client did not take the disconnect in time, dropping the connection");
        std::process::exit(0);
    });
    if spawned.is_err() {
        std::process::exit(0);
    }
}

/// The desktop is gone because its user logged out of it.
pub(crate) fn session_over() {
    tracing::info!("the session is over, disconnecting the client");
    disconnect(ProtocolIndependentCode::LogoffByUser);
}

/// End the connection when the session recorded as `rec` ends.
///
/// The keeper tears the session down, but it does not know who is connected
/// to it. Left to itself the connection outlived the desktop: the client went
/// on showing the last picture and nothing said the user was logged out.
pub(crate) fn watch(base: &Path, rec: SessionRecord, bound: Arc<Mutex<Option<BoundSession>>>) {
    let base = PathBuf::from(base);
    let spawned = std::thread::Builder::new()
        .name("linrdp-session-watch".to_owned())
        .spawn(move || {
            while !is_over(&base, &rec) {
                std::thread::sleep(WATCH_EVERY);
            }
            // Nothing is left to lock on the way out.
            *bound.lock().unwrap_or_else(|p| p.into_inner()) = None;
            session_over();
        });
    if let Err(error) = spawned {
        tracing::warn!(%error, "nothing watches the session; a logout will not disconnect the client");
    }
}

/// Whether the session is over: one of the processes it lives and dies with
/// is gone. A record from before those were written down only says so by
/// disappearing.
fn is_over(base: &Path, rec: &SessionRecord) -> bool {
    if rec.procs.is_empty() {
        return registry::read_one(base, rec.display)
            .is_none_or(|now| (&now.user, &now.runtime_dir) != (&rec.user, &rec.runtime_dir));
    }
    rec.procs.iter().any(|proc| !proc.is_alive())
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use super::*;
    use crate::session::registry::Proc;

    fn record(procs: Vec<Proc>) -> SessionRecord {
        SessionRecord {
            user: "ala".to_owned(),
            display: 11,
            runtime_dir: "/run/user/1000".to_owned(),
            xauthority: String::new(),
            locked: false,
            logind_id: None,
            bus: None,
            backend: "x11".to_owned(),
            procs,
        }
    }

    /// Regression: XFCE's "Log Out" left the client looking at a dead picture.
    #[test]
    fn a_session_is_over_when_either_of_its_processes_ends() {
        let mut x_server = Command::new("sleep").arg("60").spawn().expect("sleep");
        let mut desktop = Command::new("sleep").arg("60").spawn().expect("sleep");
        let procs = [&x_server, &desktop].map(|child| Proc::of(child.id().cast_signed()).expect("proc"));
        let rec = record(procs.to_vec());
        let nowhere = Path::new("/nonexistent");
        assert!(!is_over(nowhere, &rec));

        desktop.kill().expect("log out");
        desktop.wait().expect("reap");
        assert!(is_over(nowhere, &rec));

        x_server.kill().expect("stop");
        x_server.wait().expect("reap");
    }

    #[test]
    fn a_session_without_recorded_processes_is_over_when_its_record_goes() {
        let base = std::env::temp_dir().join(format!("linrdp-watch-{}", std::process::id()));
        std::fs::create_dir_all(&base).expect("dir");
        let rec = record(Vec::new());
        registry::write_record(&base, &rec).expect("write");
        assert!(!is_over(&base, &rec));
        registry::forget_record(&base, rec.display).expect("forget");
        assert!(is_over(&base, &rec));
        let _ = std::fs::remove_dir_all(&base);
    }
}
