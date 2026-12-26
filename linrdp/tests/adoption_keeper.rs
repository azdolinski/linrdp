//! End to end: `linrdp --adopt` supervises a desktop that outlived the
//! keeper that started it — through the real binary, with real claims, and
//! real processes standing in for the desktop.
//!
//! The scenario is the black screen this keeper exists to prevent: a
//! supervisor restart kills the keeper, the desktop survives in its logind
//! scope, the user logs out — and the X server lives on behind a record that
//! still advertises a session. Until now nothing watched that desktop; the
//! adoption keeper does, and tears everything down when the desktop ends.

use std::os::fd::AsRawFd as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn wait_until(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let end = Instant::now() + deadline;
    while Instant::now() < end {
        if cond() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    cond()
}

/// `/proc/<pid>/stat`: the state letter and the start time — the same pair
/// the keeper pins, so a recycled pid never reads as the process we spawned.
fn stat(pid: i32) -> Option<(char, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let mut fields = stat.rsplit_once(')')?.1.split_whitespace();
    let state = fields.next()?.chars().next()?;
    let start = fields.nth(18).and_then(|token| token.parse().ok())?;
    Some((state, start))
}

fn alive(pid: i32, start: u64) -> bool {
    matches!(stat(pid), Some((state, s)) if state != 'Z' && s == start)
}

fn lock_is_free(base: &Path, display: u16) -> bool {
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(base.join(format!("display-{display}.lock")))
        .expect("open the lock");
    // SAFETY: a valid fd; LOCK_NB returns instead of blocking.
    unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
}

#[test]
fn an_adopted_desktop_is_torn_down_when_its_processes_end() {
    let base = std::env::temp_dir().join(format!("linrdp-adopt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).expect("state dir");

    // Two stand-ins for the session's processes. The first is "the desktop":
    // when it exits (a logout), the keeper must end the session and stop
    // the second ("the X server") even though it is still running.
    let mut desktop = Command::new("sleep")
        .arg("600")
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn the desktop stand-in");
    let desktop_pid = i32::try_from(desktop.id()).expect("pid fits i32");
    let mut x_server = Command::new("sleep")
        .arg("600")
        .stdout(Stdio::null())
        .spawn()
        .expect("spawn the X server stand-in");
    let x_pid = i32::try_from(x_server.id()).expect("pid fits i32");
    let (desktop_start, x_start) = (
        stat(desktop_pid).expect("desktop start time").1,
        stat(x_pid).expect("X start time").1,
    );

    let record = format!(
        "user=alice\ndisplay=11\nruntime_dir=/run/user/1001\nxauthority=\nlocked=false\nbackend=x11\n\
         procs={desktop_pid}:{desktop_start},{x_pid}:{x_start}\n"
    );
    std::fs::write(base.join("display-11.session"), record).expect("seed the record");

    // The claims the worker hands over. The display lock is free — that is
    // what "the keeper is gone" means — so the worker takes it here and the
    // keeper inherits the very open file description holding it.
    let display_lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(base.join("display-11.lock"))
        .expect("open the display lock");
    // SAFETY: a valid fd; LOCK_NB returns instead of blocking.
    assert_eq!(unsafe { libc::flock(display_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    let account_lock = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(base.join("account-1001.lock"))
        .expect("open the account lock");
    // SAFETY: as above.
    assert_eq!(unsafe { libc::flock(account_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);

    let (dl, al) = (display_lock.as_raw_fd(), account_lock.as_raw_fd());
    let mut child = unsafe {
        Command::new(env!("CARGO_BIN_EXE_linrdp"))
            .args(["--adopt", "--adopt-user", "alice", "--adopt-display", "11", "--adopt-state-dir"])
            .arg(&base)
            .args(["--adopt-account-fd", "5", "--adopt-lock-fd", "4"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // SAFETY: runs between fork and exec; dup2 and fcntl only.
            .pre_exec(move || {
                unsafe {
                    if libc::dup2(dl, 4) < 0 || libc::dup2(al, 5) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::fcntl(4, libc::F_SETFD, 0) < 0 || libc::fcntl(5, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            })
            .spawn()
    }
    .expect("spawn the adoption keeper");
    // The keeper detaches: its parent exits at once, the real keeper is
    // re-parented to init.
    let status = child.wait().expect("the keeper's parent exits");
    assert!(status.success(), "the adoption keeper failed to start: {status}");

    // Drop OUR copies of the claims, so the probe below sees the keeper's.
    drop(display_lock);
    drop(account_lock);
    assert!(
        wait_until(Duration::from_secs(5), || !lock_is_free(&base, 11)),
        "the adoption keeper must hold the display claim"
    );
    assert!(base.join("display-11.session").exists(), "a live desktop keeps its record");

    // Let the keeper complete at least one poll with the desktop alive, so
    // what follows exercises the watch loop — not the immediate check at
    // startup catching an already-dead desktop.
    std::thread::sleep(Duration::from_secs(3));

    // The desktop "logs out".
    // SAFETY: signalling a child this test spawned.
    unsafe {
        libc::kill(desktop_pid, libc::SIGKILL);
    }
    let _ = desktop.wait();

    assert!(
        wait_until(Duration::from_secs(15), || !base.join("display-11.session").exists()),
        "the record is removed once the desktop has ended"
    );
    assert!(
        wait_until(Duration::from_secs(10), || !alive(x_pid, x_start)),
        "the session's other process is stopped too — an X server with no desktop is the black screen"
    );
    let _ = x_server.wait();
    assert!(
        wait_until(Duration::from_secs(5), || lock_is_free(&base, 11)),
        "the claim is released when the keeper exits"
    );
    let _ = std::fs::remove_dir_all(&base);
}
