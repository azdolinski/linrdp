//! One client per desktop: the newest authenticated connection takes over.
//!
//! `ironrdp-server` can preempt a live session, but only inside
//! `RdpServer::run`, where one process sees every connection. linrdp serves
//! each connection from a process of its own, so there the second client was
//! simply attached next to the first. Both then drove one screen: each worker
//! enforces its own client's desktop size, so with clients of different sizes
//! the desktop was resized back and forth every two seconds, for both of them.
//!
//! So the takeover is made between processes. A worker claims the desktop
//! with a `flock` held until the process is gone. A newcomer that finds it
//! held asks the holder to leave ([`EVICT_SIGNAL`]) and waits for the lock.
//! Because only the holder's exit releases it, the holder's teardown (locking
//! the session, stopping audio) is over before the newcomer touches anything.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use ironrdp_server::ServerEvent;
use tokio::sync::mpsc::UnboundedSender;

use super::registry::{Proc, SessionRecord};

/// Asks a worker to give its desktop up to a newer connection.
const EVICT_SIGNAL: libc::c_int = libc::SIGUSR1;

/// How long the holder gets to tell its client why and to wind down. A holder
/// whose client's link is dead can be stuck in a write, and the newcomer is
/// authenticated and waiting, so past this it is killed.
const GRACE: Duration = Duration::from_secs(3);

/// When to give up on the claim altogether. Later than [`GRACE`] by enough
/// for a killed holder, and for a second newcomer ahead of this one.
const DEADLINE: Duration = Duration::from_secs(12);

const POLL: Duration = Duration::from_millis(20);

/// The claim this process holds, kept until it exits. Never dropped earlier:
/// the lock is what tells a newcomer that this worker is completely gone.
static HELD: Mutex<Option<File>> = Mutex::new(None);

/// Become the one worker serving `user`'s desktop, ending the connection that
/// was. Only for an account that has already been authenticated.
///
/// Call it when the desktop is up, right before attaching to it. A worker can
/// tell its client why it is leaving only once it serves it, and starting a
/// desktop takes many seconds: claimed before that, a worker evicted meanwhile
/// is killed without a word, its client reconnects by itself, and the two
/// clients evict each other for as long as the start takes. It also means a
/// login whose desktop fails to start costs nobody their connection.
///
/// Keyed by uid, like the account lock: names can be spelled several ways.
pub(crate) fn claim_account(base: &Path, user: &str) -> anyhow::Result<()> {
    let uid = super::privilege::lookup_user(user)
        .with_context(|| format!("look up {user}"))?
        .uid;
    claim_and_hold(base, &uid.to_string())
}

/// [`claim_account`] for a session with a record, which is read again: the
/// worker that just left locked the session on its way out, and a record read
/// before that would leave it locked for the client now taking it over.
pub(crate) fn claim_session(base: &Path, rec: &SessionRecord) -> anyhow::Result<SessionRecord> {
    claim_account(base, &rec.user)?;
    // The slot's number alone does not say it is still the same session: it
    // may have ended meanwhile and the number gone to another account.
    super::registry::read_one(base, rec.display)
        .filter(|now| (&now.user, &now.runtime_dir) == (&rec.user, &rec.runtime_dir))
        .with_context(|| format!("the session of {} ended while it was being taken over", rec.user))
}

/// The same for the shared screen `session.console` names, which is one
/// desktop whoever logs in.
pub(crate) fn claim_console(base: &Path) -> anyhow::Result<()> {
    claim_and_hold(base, "console")
}

fn claim_and_hold(base: &Path, desktop: &str) -> anyhow::Result<()> {
    let file = claim(base, desktop, GRACE, DEADLINE)?;
    *HELD.lock().unwrap_or_else(|p| p.into_inner()) = Some(file);
    Ok(())
}

fn claim(base: &Path, desktop: &str, grace: Duration, deadline: Duration) -> anyhow::Result<File> {
    let path = base.join(format!("client-{desktop}.lock"));
    // std opens close-on-exec, so no helper this worker starts can keep the
    // claim alive after it.
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .with_context(|| format!("open {}", path.display()))?;

    let started = Instant::now();
    // The holder already asked to leave, and when. With several newcomers the
    // holder can change while this one waits, and the next one is asked too.
    let mut asked: Option<(Proc, Instant)> = None;
    loop {
        // SAFETY: a valid open fd; LOCK_NB returns rather than blocking.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            break;
        }
        let error = std::io::Error::last_os_error();
        anyhow::ensure!(
            matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted),
            "lock {}: {error}",
            path.display()
        );
        anyhow::ensure!(
            started.elapsed() < deadline,
            "another connection still holds this desktop after {deadline:?} ({})",
            path.display()
        );
        // Between taking the lock and writing its name a holder is briefly
        // unnamed; the record then names a dead process and is not acted on.
        if let Some(holder) = holder(&mut file) {
            match asked {
                Some((proc, at)) if proc == holder => {
                    if at.elapsed() >= grace && signal(&holder, libc::SIGKILL) {
                        tracing::warn!(pid = holder.pid, "the previous connection did not leave in time, killed it");
                    }
                }
                _ => {
                    if signal(&holder, EVICT_SIGNAL) {
                        tracing::info!(pid = holder.pid, desktop, "taking the desktop over from an earlier connection");
                        asked = Some((holder, Instant::now()));
                    }
                }
            }
        }
        std::thread::sleep(POLL);
    }

    let me = Proc::of(std::process::id().cast_signed()).context("read this process's start time")?;
    file.set_len(0).context("clear the desktop claim")?;
    file.rewind().context("rewind the desktop claim")?;
    file.write_all(me.encode().as_bytes()).context("record the desktop claim")?;
    Ok(file)
}

fn holder(file: &mut File) -> Option<Proc> {
    let mut text = String::new();
    file.rewind().ok()?;
    file.read_to_string(&mut text).ok()?;
    Proc::decode(text.trim())
}

/// Signal exactly the process recorded, or nobody.
///
/// Through a pidfd: once it is open the pid cannot come to mean another
/// process, so checking the start time after opening it leaves no window.
fn signal(proc: &Proc, signal: libc::c_int) -> bool {
    // SAFETY: plain syscall taking a pid and no flags.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, proc.pid, 0) };
    let Ok(fd) = i32::try_from(fd) else { return false };
    if fd < 0 {
        return false;
    }
    // SAFETY: a descriptor the kernel just gave us, owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if !proc.is_alive() {
        return false;
    }
    // SAFETY: a valid pidfd; a null siginfo means the same as `kill`.
    unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signal,
            core::ptr::null::<libc::siginfo_t>(),
            0,
        ) == 0
    }
}

/// End this worker's connection when a newer one asks for the desktop.
///
/// The client is told it was replaced. Without the reason it would take the
/// drop for a network fault, reconnect by itself, and evict the client that
/// replaced it. Call before serving: until the handler is installed the
/// signal's default action ends the process.
pub(crate) fn leave_when_evicted(events: UnboundedSender<ServerEvent>) -> anyhow::Result<()> {
    let mut asked = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::from_raw(EVICT_SIGNAL))
        .context("listen for takeover requests")?;
    tokio::spawn(async move {
        if asked.recv().await.is_some() {
            tracing::info!("another connection took this desktop over, disconnecting this client");
            let _ = events.send(ServerEvent::EvictedByOtherConnection);
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::PathBuf;
    use std::process::{Child, Command};

    use super::*;

    const HOLDER_DIR: &str = "LINRDP_TEST_TAKEOVER_DIR";
    const HOLDER_STUBBORN: &str = "LINRDP_TEST_TAKEOVER_STUBBORN";

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("linrdp-takeover-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create test dir");
            Self(path)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Not a test: the body of the other worker, run in a process of its own.
    #[test]
    #[ignore = "helper process for the takeover tests"]
    fn holder_process() {
        let Some(dir) = std::env::var_os(HOLDER_DIR) else { return };
        if std::env::var_os(HOLDER_STUBBORN).is_some() {
            // SAFETY: ignoring a signal in a process that does nothing else.
            unsafe { libc::signal(EVICT_SIGNAL, libc::SIG_IGN) };
        }
        let _claim = claim(Path::new(&dir), "1000", GRACE, DEADLINE).expect("claim");
        std::thread::sleep(Duration::from_secs(60));
    }

    fn start_holder(dir: &Dir, stubborn: bool) -> Child {
        let mut command = Command::new(std::env::current_exe().expect("test binary"));
        command
            .args(["--ignored", "--exact", "session::takeover::tests::holder_process"])
            .env(HOLDER_DIR, &dir.0);
        if stubborn {
            command.env(HOLDER_STUBBORN, "1");
        }
        let child = command.spawn().expect("start holder");
        let pid = child.id().cast_signed();
        let until = Instant::now() + Duration::from_secs(10);
        while recorded(dir).is_none_or(|proc| proc.pid != pid) {
            assert!(Instant::now() < until, "the holder never claimed the desktop");
            std::thread::sleep(Duration::from_millis(10));
        }
        child
    }

    fn recorded(dir: &Dir) -> Option<Proc> {
        holder(&mut File::open(dir.0.join("client-1000.lock")).ok()?)
    }

    #[test]
    fn a_newcomer_ends_the_connection_that_held_the_desktop() {
        let dir = Dir::new("polite");
        let mut first = start_holder(&dir, false);

        let _claim = claim(&dir.0, "1000", GRACE, DEADLINE).expect("take over");

        // Asked, not killed: SIGUSR1 is what lets the client be told why.
        assert_eq!(first.wait().expect("reap").signal(), Some(EVICT_SIGNAL));
        assert_eq!(recorded(&dir).expect("record").pid, std::process::id().cast_signed());
    }

    #[test]
    fn a_connection_that_will_not_leave_is_killed() {
        let dir = Dir::new("stubborn");
        let mut first = start_holder(&dir, true);

        let _claim = claim(&dir.0, "1000", Duration::from_millis(200), DEADLINE).expect("take over");

        assert_eq!(first.wait().expect("reap").signal(), Some(libc::SIGKILL));
    }

    #[test]
    fn another_accounts_desktop_is_left_alone() {
        let dir = Dir::new("other");
        let mut first = start_holder(&dir, false);

        let _claim = claim(&dir.0, "1001", GRACE, DEADLINE).expect("claim");

        assert!(first.try_wait().expect("poll").is_none(), "the other account's worker must live");
        first.kill().expect("stop holder");
        first.wait().expect("reap");
    }

    /// A recycled pid: alive, but not the process that was recorded.
    #[test]
    fn a_process_that_only_shares_the_pid_is_not_signalled() {
        let mut bystander = Command::new("sleep").arg("60").spawn().expect("sleep");
        let mut proc = Proc::of(bystander.id().cast_signed()).expect("proc");
        proc.start_ticks += 1;

        assert!(!signal(&proc, libc::SIGKILL));

        assert!(bystander.try_wait().expect("poll").is_none());
        bystander.kill().expect("stop");
        bystander.wait().expect("reap");
    }

    #[tokio::test]
    async fn the_evicted_client_is_told_another_connection_took_over() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        leave_when_evicted(tx).expect("listen");

        let me = Proc::of(std::process::id().cast_signed()).expect("proc");
        assert!(signal(&me, EVICT_SIGNAL));

        let event = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("in time");
        assert!(matches!(event, Some(ServerEvent::EvictedByOtherConnection)));
    }
}
