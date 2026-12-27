//! The supervisor: bind, accept, fork, reap. It never speaks RDP.
//!
//! Forking before any protocol runs is what removes the routing problem.
//! The child learns which desktop to serve from its own CredSSP exchange,
//! not from the client-supplied X.224 `mstshash` cookie — that field is
//! unauthenticated and must never decide whose desktop someone reaches.
//!
//! One process owns every listener the configuration names. It used to own
//! exactly one, which is why serving a second port meant a second systemd unit
//! with a second copy of every setting in its `ExecStart`.

use core::net::IpAddr;
use core::time::Duration;
use std::collections::HashMap;
use std::net::TcpListener;
use std::os::fd::AsRawFd as _;

use anyhow::Context as _;

use crate::config::{self, Config, Limits};

/// A listening socket and the configuration line that produced it.
#[derive(Debug)]
pub(crate) struct Bound {
    listener: TcpListener,
    /// The `bind` literal from the file, handed to the worker verbatim. Not a
    /// re-formatted `SocketAddr`: `0.0.0.0:3389`, `[::]:3389` and
    /// `[::ffff:0.0.0.0]:3389` can name one socket, and `Display` hands back a
    /// spelling the operator never wrote, which the worker would then fail to
    /// find in the very file it came from.
    bind: String,
    /// The listener's RDP-UDP port, when `features.udp` is on: one socket for
    /// every connection it serves ([MS-RDPEUDP] 2.1), read by the supervisor
    /// and shared with the workers for sending (see `udp_dispatch`).
    udp: Option<std::net::UdpSocket>,
}

/// Bind the RDP-UDP port of a listener, on the same address as its TCP port
/// ([MS-RDPEMT] 3.1.1). A failure costs that listener UDP, not the service.
fn bind_udp(config: &Config, bind: &str) -> Option<std::net::UdpSocket> {
    if !wants_udp(config, bind) {
        return None;
    }
    match crate::udp_dispatch::bind_shared(bind) {
        Ok(socket) => Some(socket),
        Err(error) => {
            tracing::warn!(%bind, %error, "RDP-UDP: cannot bind; this listener serves TCP only until it can");
            None
        }
    }
}

fn wants_udp(config: &Config, bind: &str) -> bool {
    config
        .effective(bind)
        .map(|effective| effective.features.udp)
        .unwrap_or(false)
}

/// How often a listener without its UDP port tries for it again.
const UDP_RETRY: Duration = Duration::from_secs(5);

/// Try again for the UDP ports that could not be bound at the start: whoever
/// held one may have gone since. Connections accepted from then on have UDP.
fn retry_udp(config: &Config, live: &mut [Bound]) {
    for bound in live {
        if bound.udp.is_none()
            && wants_udp(config, &bound.bind)
            && let Ok(socket) = crate::udp_dispatch::bind_shared(&bound.bind)
        {
            tracing::info!(bind = %bound.bind, "RDP-UDP: the port is free now; new connections have UDP");
            bound.udp = Some(socket);
        }
    }
}

/// Bind every listener the configuration names, or none of them.
///
/// A partial start is worse than no start. The shape this replaces is one port
/// for every client and one for the PAM-free logon screen; if the first fails
/// and the second succeeds, the process is *healthy*, so `Restart=on-failure`
/// never fires and monitoring stays green while the port everybody uses is
/// dead. Exiting hands both of those back for free.
///
/// Every failure is reported, not just the first: an operator with two typos
/// should learn both in one run.
pub(crate) fn bind_all(config: &Config) -> anyhow::Result<Vec<Bound>> {
    let mut bound = Vec::new();
    let mut failures = Vec::new();

    for listener in &config.listeners {
        match TcpListener::bind(listener.bind.as_str()) {
            Ok(socket) => bound.push(Bound {
                listener: socket,
                bind: listener.bind.clone(),
                udp: bind_udp(config, &listener.bind),
            }),
            Err(error) => failures.push(format!("{}: {error}", listener.bind)),
        }
    }

    if !failures.is_empty() {
        // The listening socket is what stops two supervisors, so this is where
        // that shows up — as "address already in use", which describes the
        // symptom and not the cause. Name the process holding it.
        // Reached when the pid file said nothing — no file, or a supervisor
        // that never got far enough to write one — so the port is the only
        // witness left. Ask it who is there anyway: a hand-started
        // `--listener`, or a supervisor whose /run was not writable, is
        // exactly the case the earlier check cannot cover.
        let held_by = match crate::daemon::look(&crate::daemon::ports_of(config)) {
            Some(found) => format!(
                "\n  another linrdp supervisor is running (pid {}, {})",
                found.pid,
                found.health.describe()
            ),
            None => String::new(),
        };
        // `bound` is dropped on the way out, so nothing stays half-open.
        anyhow::bail!(
            "cannot bind {} of {} listeners, so none of them were kept:\n  - {}{held_by}",
            failures.len(),
            config.listeners.len(),
            failures.join("\n  - ")
        );
    }

    Ok(bound)
}

/// Which worker is serving whom, so a budget can be enforced on it.
///
/// Every accepted connection used to become a `fork` with nothing counting
/// the result. A client that opened sockets and then said nothing therefore
/// cost a process each, indefinitely — the negotiation they were stuck in had
/// no deadline — until the host ran out of processes, memory or descriptors.
/// Neither the total nor the per-address share was bounded, and neither could
/// be, because nothing knew what was running.
#[derive(Debug)]
struct Workers {
    /// pid → the address it is serving.
    live: HashMap<i32, IpAddr>,
    limits: Limits,
    /// Refusals since the last time one was reported, so a flood becomes one
    /// line and a count rather than a log the size of the attack.
    refused: u64,
    last_report: Option<std::time::Instant>,
}

impl Workers {
    /// How often a refusal is reported while one is ongoing.
    const REPORT_EVERY: Duration = Duration::from_secs(10);

    fn new(limits: Limits) -> Self {
        Self {
            live: HashMap::new(),
            limits,
            refused: 0,
            last_report: None,
        }
    }

    /// Reap every worker that has exited, freeing its share of both budgets.
    ///
    /// This is why SIGCHLD is no longer `SIG_IGN`: auto-reaping meant a child
    /// vanished without the supervisor ever learning it had, so a registry
    /// would only ever have grown.
    fn reap(&mut self, dispatch: &mut crate::udp_dispatch::Dispatch) {
        loop {
            let mut status = 0;
            // SAFETY: waiting on our own children; WNOHANG never blocks.
            let dead = unsafe { libc::waitpid(-1, &mut status, libc::WNOHANG) };
            if dead <= 0 {
                return; // 0 = children but none finished, -1 = no children
            }
            self.live.remove(&dead);
            dispatch.remove_worker(dead);
        }
    }

    /// Whether another connection from `peer` may be served, and why not.
    fn admit(&mut self, peer: IpAddr) -> Result<(), String> {
        let total = u32::try_from(self.live.len()).unwrap_or(u32::MAX);
        if total >= self.limits.max_workers {
            return Err(format!(
                "{total} connections are already in flight (limits.max_workers)"
            ));
        }
        let from_peer = u32::try_from(self.live.values().filter(|ip| **ip == peer).count()).unwrap_or(u32::MAX);
        if from_peer >= self.limits.max_per_client {
            return Err(format!(
                "{peer} already holds {from_peer} connections (limits.max_per_client)"
            ));
        }
        Ok(())
    }

    fn record(&mut self, pid: i32, peer: IpAddr) {
        self.live.insert(pid, peer);
    }

    /// Note a refusal, reporting at most one line per [`Self::REPORT_EVERY`].
    fn note_refusal(&mut self, peer: IpAddr, reason: &str) {
        self.refused += 1;
        let now = std::time::Instant::now();
        if self.last_report.is_some_and(|at| now.duration_since(at) < Self::REPORT_EVERY) {
            return;
        }
        self.last_report = Some(now);
        tracing::warn!(
            %peer,
            %reason,
            refused = self.refused,
            live = self.live.len(),
            "refusing a connection — the host's connection budget is full"
        );
        self.refused = 0;
    }
}

/// Accept on every listener and fork a worker for each connection.
///
/// One thread, `poll`, and no async runtime: `fork` in a multi-threaded tokio
/// runtime is a footgun — only the calling thread survives in the child, so
/// any runtime state is poisoned. That constraint is why this is a hand-rolled
/// poll loop rather than anything built on mio.
pub(crate) fn run(mut live: Vec<Bound>, config: &Config, limits: Limits) -> anyhow::Result<()> {
    anyhow::ensure!(!live.is_empty(), "no listeners to accept on");
    let mut workers = Workers::new(limits);
    let mut dispatch = crate::udp_dispatch::Dispatch::default();
    tracing::info!(
        max_workers = limits.max_workers,
        max_per_client = limits.max_per_client,
        handshake_seconds = limits.handshake_seconds,
        "connection budget"
    );

    for bound in &live {
        // Not an optimisation. A connection reset between `poll` reporting
        // POLLIN and `accept` running leaves `accept` blocking (see the BUGS
        // section of select(2)) — with one listener that only stalled itself,
        // with several it stalls every other port in this same thread.
        bound
            .listener
            .set_nonblocking(true)
            .with_context(|| format!("make {} non-blocking", bound.bind))?;
        tracing::info!(bind = %bound.bind, udp = bound.udp.is_some(), "listening");
    }

    // Children are reaped by hand, not by `SIGCHLD = SIG_IGN`.
    //
    // Auto-reaping was simpler and is why nothing could be counted: a worker
    // vanished without the supervisor ever learning it had, so [`Workers`]
    // would only ever have grown and the budget above would have closed the
    // service down after `max_workers` connections in total rather than at
    // once. Explicit `waitpid(WNOHANG)` is what makes the registry true.
    //
    // The disposition still belongs to the supervisor alone — it is inherited
    // across fork *and* exec — so each forked child restores the default
    // before exec; see `session::keeper::restore_default_sigchld`.
    //
    // SAFETY: SIG_DFL is the disposition every process starts with; setting it
    // is async-signal-safe.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };

    let mut udp_tried = std::time::Instant::now();
    loop {
        // Before polling, so a worker that exited while we were blocked has
        // already given its share back by the time the next client asks.
        workers.reap(&mut dispatch);
        if udp_tried.elapsed() >= UDP_RETRY {
            retry_udp(config, &mut live);
            udp_tried = std::time::Instant::now();
        }

        // The listeners first (their index is the listener's), then each
        // listener's UDP port, then each worker's UDP channel.
        let mut fds: Vec<libc::pollfd> = live
            .iter()
            .map(|bound| bound.listener.as_raw_fd())
            .collect::<Vec<_>>()
            .into_iter()
            .map(|fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let udp_ports: Vec<(usize, usize)> = live
            .iter()
            .enumerate()
            .filter_map(|(listener, bound)| {
                let socket = bound.udp.as_ref()?;
                fds.push(libc::pollfd {
                    fd: socket.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                Some((fds.len() - 1, listener))
            })
            .collect();
        let channels: Vec<(usize, i32)> = dispatch
            .channels()
            .map(|(pid, channel)| {
                fds.push(libc::pollfd {
                    fd: channel.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                });
                (fds.len() - 1, pid)
            })
            .collect();
        let count = libc::nfds_t::try_from(fds.len()).expect("a descriptor per listener and per worker");

        // A timeout rather than an indefinite wait: a child's exit no longer
        // interrupts `poll` (SIGCHLD is SIG_DFL, which is ignored without a
        // handler), so this is what brings the loop back to `reap` on a quiet
        // port. One second is far below any timescale a client notices and far
        // above any cost worth counting.
        //
        // SAFETY: `fds` holds `count` initialised pollfd values for the whole
        // call, and nothing else touches it meanwhile.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), count, 1_000) };

        if ready < 0 {
            let error = std::io::Error::last_os_error();
            // SIGCHLD is ignored, but SIGWINCH, SIGHUP and the SIGCONT after a
            // debugger's SIGSTOP all land here. Exiting on those would mean a
            // server that dies when somebody attaches strace to it.
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            // A permanent poll error would otherwise spin, filling the log at
            // the speed of the disk.
            tracing::error!(%error, "poll failed — retrying");
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }

        for &(index, listener) in &udp_ports {
            if fds[index].revents & libc::POLLIN != 0
                && let Some(socket) = &live[listener].udp
            {
                dispatch.read_socket(listener, socket);
            }
        }
        for &(index, pid) in &channels {
            // POLLHUP too: reading is what finds the channel closed.
            if fds[index].revents != 0 {
                dispatch.read_channel(pid);
            }
        }

        let mut dead = Vec::new();
        for (index, pollfd) in fds.iter().enumerate().take(live.len()) {
            match verdict(pollfd.revents) {
                Verdict::Dead => dead.push(index),
                Verdict::Ready => accept_all(index, &live[index], &mut workers, &mut dispatch),
                Verdict::Idle => {}
            }
        }

        // A listening TCP socket does not die on its own; this is here to stop
        // a bug in our own descriptor handling from becoming a busy loop that
        // reports the same dead fd forever.
        for index in dead.into_iter().rev() {
            let gone = live.remove(index);
            tracing::error!(
                bind = %gone.bind,
                "listening socket became unusable — this address is no longer served"
            );
        }
        anyhow::ensure!(
            !live.is_empty(),
            "every listening socket is gone; there is nothing left to accept on"
        );
    }
}

/// What one listener's `revents` means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Somebody is waiting.
    Ready,
    /// Nothing happened on this one.
    Idle,
    /// The descriptor is no longer a listening socket. It has to leave the
    /// set: `poll` reports an error condition again immediately, so a loop
    /// that only logged it would spin at the speed of the disk.
    Dead,
}

fn verdict(revents: i16) -> Verdict {
    if revents & (libc::POLLNVAL | libc::POLLERR | libc::POLLHUP) != 0 {
        Verdict::Dead
    } else if revents & libc::POLLIN != 0 {
        Verdict::Ready
    } else {
        Verdict::Idle
    }
}

/// Take every connection this listener has ready.
///
/// Level-triggered poll would report the socket again, but draining keeps one
/// busy port from having to wait a full poll cycle per connection while a
/// quiet one is checked.
fn accept_all(listener: usize, bound: &Bound, workers: &mut Workers, dispatch: &mut crate::udp_dispatch::Dispatch) {
    loop {
        match bound.listener.accept() {
            Ok((stream, peer)) => {
                // Anything that finished while this listener was draining
                // counts against the budget until it is reaped.
                workers.reap(dispatch);
                if let Err(reason) = workers.admit(peer.ip()) {
                    // Closing is the refusal. There is nothing to say in RDP
                    // before a connection has negotiated anything, and
                    // forking a worker to say it would spend exactly the
                    // resource being protected.
                    workers.note_refusal(peer.ip(), &reason);
                    drop(stream);
                    continue;
                }
                // The worker's line to the UDP port, when this listener has
                // one. Without it the worker serves TCP only.
                let udp = bound
                    .udp
                    .as_ref()
                    .and_then(|socket| match crate::udp_dispatch::Dispatch::channel_pair() {
                        Ok((ours, theirs)) => Some((ours, theirs, socket)),
                        Err(error) => {
                            tracing::warn!(%error, "RDP-UDP: no channel for this worker; it serves TCP only");
                            None
                        }
                    });
                // SAFETY: the supervisor is single-threaded here (no tokio
                // runtime), so the child inherits a consistent address space.
                match unsafe { libc::fork() } {
                    -1 => tracing::error!(
                        error = %std::io::Error::last_os_error(),
                        bind = %bound.bind,
                        "fork failed"
                    ),
                    0 => {
                        crate::session::keeper::restore_default_sigchld();
                        let udp_fds = udp
                            .as_ref()
                            .map(|(_, theirs, socket)| (theirs.as_raw_fd(), socket.as_raw_fd()));
                        exec_worker(stream, udp_fds, &worker_argv(&bound.bind));
                        // exec_worker only returns on failure.
                        std::process::exit(1);
                    }
                    pid => {
                        workers.record(pid, peer.ip());
                        if let Some((ours, theirs, _)) = udp {
                            dispatch.add_worker(pid, listener, ours);
                            drop(theirs); // the child has its copy
                        }
                        tracing::debug!(
                            %peer,
                            pid,
                            bind = %bound.bind,
                            live = workers.live.len(),
                            "forked worker"
                        );
                        drop(stream); // the child owns it now
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                tracing::warn!(bind = %bound.bind, %error, "accept failed");
                return;
            }
        }
    }
}

/// Everything a worker is told, which is only which listener it is serving.
///
/// No setting appears here. A worker reads the same file the supervisor read
/// and looks its listener up by this string, so there is no second place a
/// value could come from and no flag that could silently outrank the file.
fn worker_argv(bind: &str) -> Vec<String> {
    let mut argv = vec!["--listener".to_owned(), bind.to_owned()];
    if !config::path_is_default() {
        argv.push("--config".to_owned());
        argv.push(config::path().display().to_string());
    }
    // The one thing a worker is told that the file does not say, and it says
    // nothing about what is served — only how loudly. `linrdp debug` is worth
    // little if the interesting half, which is the session, keeps logging at
    // the level the machine uses every day.
    if let Some(filter) = crate::logging::override_filter() {
        argv.push("--log-level".to_owned());
        argv.push(filter.to_owned());
    }
    argv
}

/// The path the supervisor should exec for each worker.
///
/// `/proc/self/exe` — which is what `current_exe` reads — keeps pointing at
/// the *inode* this process was started from. Replace the binary in place
/// (`install`, a package upgrade) and the link becomes
/// `/usr/local/bin/linrdp (deleted)`, which `current_exe` hands back verbatim,
/// suffix and all. `execv` on that fails with ENOENT, so every worker died
/// between fork and its first line of code: connections were reset with
/// nothing anywhere saying why, until the service happened to be restarted.
///
/// Stripping the suffix leaves the path the operator installed to, so a
/// running supervisor picks up an upgraded binary on the next connection
/// instead of breaking on it.
fn worker_program(exe: &std::path::Path) -> std::path::PathBuf {
    let raw = exe.as_os_str().as_encoded_bytes();
    match raw.strip_suffix(b" (deleted)") {
        Some(trimmed) => {
            // SAFETY: the bytes came from an OsStr and are a prefix of it, so
            // they are still whatever encoding the platform uses for paths.
            let trimmed = unsafe { std::ffi::OsString::from_encoded_bytes_unchecked(trimmed.to_vec()) };
            std::path::PathBuf::from(trimmed)
        }
        None => exe.to_path_buf(),
    }
}

/// Move `stream` to fd 3 and exec the worker with `--serve-fd 3`; with
/// `udp` (the worker's channel and the listener's UDP socket), those go to
/// fds 4 and 5.
fn exec_worker(stream: std::net::TcpStream, udp: Option<(i32, i32)>, argv: &[String]) {
    use std::os::fd::IntoRawFd as _;

    let fd = stream.into_raw_fd();
    // Out of the way first: any of the three may already sit on 3, 4 or 5,
    // and placing one there would close another before it was moved.
    let high = |fd: i32| {
        // SAFETY: duplicating a descriptor this process owns.
        unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 10) }
    };
    let fd = high(fd);
    let udp = udp.map(|(channel, socket)| (high(channel), high(socket)));
    if fd < 0 || udp.is_some_and(|(channel, socket)| channel < 0 || socket < 0) {
        tracing::error!(error = %std::io::Error::last_os_error(), "worker: cannot move its descriptors");
        return;
    }
    if let Some((channel, socket)) = udp {
        for (from, to) in [
            (channel, crate::udp_dispatch::CHANNEL_FD),
            (socket, crate::udp_dispatch::SOCKET_FD),
        ] {
            // SAFETY: dup2 onto a descriptor the child does not otherwise
            // use; dup2 leaves the copy without close-on-exec.
            if unsafe { libc::dup2(from, to) } < 0 {
                tracing::error!(error = %std::io::Error::last_os_error(), "worker: cannot place its UDP descriptors");
                return;
            }
        }
    }
    // SAFETY: dup2 onto a descriptor the child does not otherwise use.
    if unsafe { libc::dup2(fd, 3) } < 0 {
        tracing::error!(error = %std::io::Error::last_os_error(), "worker: cannot place the socket on fd 3");
        return;
    }
    // dup2 clears FD_CLOEXEC on the copy, which is what lets the socket
    // survive the exec — except when oldfd == newfd, where POSIX says dup2
    // does nothing at all, close-on-exec included. With a single listener the
    // accepted socket could never land on fd 3; with several it can, and the
    // worker would then have been exec'd onto a descriptor closed out from
    // under it: EBADF, connection dropped, nothing in the log.
    //
    // SAFETY: fd 3 is the descriptor just established above.
    if unsafe { libc::fcntl(3, libc::F_SETFD, 0) } < 0 {
        tracing::error!(error = %std::io::Error::last_os_error(), "worker: cannot clear close-on-exec on fd 3");
        return;
    }
    let exe = match std::env::current_exe() {
        Ok(exe) => worker_program(&exe),
        Err(error) => {
            tracing::error!(%error, "worker: cannot locate the linrdp binary");
            return;
        }
    };
    let Ok(exe_c) = std::ffi::CString::new(exe.as_os_str().as_encoded_bytes()) else {
        tracing::error!(path = %exe.display(), "worker: binary path contains a NUL");
        return;
    };

    let mut cstrings: Vec<std::ffi::CString> = vec![exe_c.clone()];
    for arg in argv {
        if let Ok(c) = std::ffi::CString::new(arg.as_str()) {
            cstrings.push(c);
        }
    }
    let udp_args: &[&str] = if udp.is_some() {
        &["--udp-channel-fd", "4", "--udp-socket-fd", "5"]
    } else {
        &[]
    };
    for literal in ["--serve-fd", "3"].iter().chain(udp_args) {
        if let Ok(c) = std::ffi::CString::new(*literal) {
            cstrings.push(c);
        }
    }

    let mut ptrs: Vec<*const core::ffi::c_char> = cstrings.iter().map(|c| c.as_ptr()).collect();
    ptrs.push(core::ptr::null());
    // SAFETY: NUL-terminated argv built above; execv only returns on failure.
    unsafe { libc::execv(exe_c.as_ptr(), ptrs.as_ptr()) };
    // Only reachable on failure, and it must never be silent again: this is
    // the process that was about to become the whole connection.
    tracing::error!(
        program = %exe.display(),
        error = %std::io::Error::last_os_error(),
        "worker: exec failed — the connection is being dropped"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_with(binds: &[&str]) -> Config {
        let listeners = binds
            .iter()
            .map(|bind| format!("  - bind: {bind}\n    auth: both\n"))
            .collect::<String>();
        serde_norway::from_str(&format!("listeners:\n{listeners}")).expect("parses")
    }

    fn limits(max_workers: u32, max_per_client: u32) -> Limits {
        Limits {
            max_workers,
            max_per_client,
            handshake_seconds: 30,
        }
    }

    fn ip(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    /// Every accepted connection is a `fork`, and nothing counted them.
    ///
    /// Regression: a client could open sockets and say nothing — the
    /// negotiation they were stuck in had no deadline — and each one cost a
    /// process for as long as it stayed open, until the host ran out of
    /// processes, memory or descriptors. Unauthenticated, and from one
    /// address.
    #[test]
    fn the_host_stops_forking_once_its_budget_is_full() {
        let mut workers = Workers::new(limits(3, 3));
        for pid in 1..=3 {
            workers.admit(ip(pid as u8)).expect("under the limit");
            workers.record(pid, ip(pid as u8));
        }
        let refusal = workers.admit(ip(9)).expect_err("the fourth must be refused");
        assert!(refusal.contains("max_workers"), "the refusal names the limit: {refusal}");
    }

    /// One address must not be able to spend the whole host's budget.
    #[test]
    fn one_client_cannot_take_more_than_its_share() {
        let mut workers = Workers::new(limits(100, 2));
        for pid in 1..=2 {
            workers.admit(ip(1)).expect("under the per-client limit");
            workers.record(pid, ip(1));
        }
        let refusal = workers.admit(ip(1)).expect_err("a third from the same address");
        assert!(refusal.contains("max_per_client"), "got: {refusal}");

        // And a different client is unaffected — the limit is per address,
        // not a way for one attacker to close the service to everybody.
        workers.admit(ip(2)).expect("another address still gets in");
    }

    /// A budget that is never given back is a service that stops serving.
    /// Reaping is what makes the registry a count of what is *live*.
    #[test]
    fn a_finished_worker_gives_its_share_back() {
        let mut workers = Workers::new(limits(1, 1));
        workers.record(4242, ip(1));
        assert!(workers.admit(ip(1)).is_err(), "full while it is running");

        // What `reap` does when waitpid reports this pid.
        workers.live.remove(&4242);
        workers.admit(ip(1)).expect("the number is free again once the worker is gone");
    }

    /// An error condition on a listening socket has to take it out of the
    /// set. `poll` reports the same condition on the next call and every call
    /// after it, so a loop that logged and carried on would spin — filling
    /// /var/log/linrdp at the speed of the disk while serving nobody.
    #[test]
    fn a_broken_listener_leaves_the_set_rather_than_being_polled_again() {
        for condition in [libc::POLLNVAL, libc::POLLERR, libc::POLLHUP] {
            assert_eq!(verdict(condition), Verdict::Dead, "revents {condition:#x}");
        }
        // Even alongside readable data: the socket is going away either way.
        assert_eq!(verdict(libc::POLLIN | libc::POLLERR), Verdict::Dead);
    }

    #[test]
    fn a_readable_listener_is_accepted_on_and_a_quiet_one_is_left_alone() {
        assert_eq!(verdict(libc::POLLIN), Verdict::Ready);
        assert_eq!(verdict(0), Verdict::Idle);
    }

    /// A binary replaced underneath a running supervisor.
    ///
    /// Regression: `install` over `/usr/local/bin/linrdp` unlinks the old
    /// inode, so `/proc/self/exe` — and therefore `current_exe` — reads
    /// `/usr/local/bin/linrdp (deleted)`. `execv` on that returns ENOENT and
    /// every worker died before its first line of code: connections reset,
    /// nothing in the log but "forked worker".
    #[test]
    fn a_replaced_binary_is_exec_ed_at_its_real_path() {
        assert_eq!(
            worker_program(std::path::Path::new("/usr/local/bin/linrdp (deleted)")),
            std::path::Path::new("/usr/local/bin/linrdp"),
            "the suffix the kernel adds is not part of the path"
        );
    }

    /// And a path that merely looks like one is left alone.
    #[test]
    fn an_ordinary_path_is_untouched() {
        for path in ["/usr/local/bin/linrdp", "/opt/my (deleted) tools/linrdp", "linrdp"] {
            assert_eq!(worker_program(std::path::Path::new(path)), std::path::Path::new(path));
        }
    }

    /// The worker finds its settings by matching this string against the file,
    /// so it has to be the string the file contains — not `SocketAddr`'s idea
    /// of how to write the same address.
    #[test]
    fn the_listener_argument_is_the_bind_literal_verbatim() {
        assert_eq!(
            worker_argv("[::1]:3389"),
            vec!["--listener".to_owned(), "[::1]:3389".to_owned()]
        );
    }

    /// Nothing that decides *what is served* reaches a worker through argv. A
    /// setting smuggled in here would outrank the configuration file silently,
    /// which is the whole arrangement this replaces.
    ///
    /// `--log-level` is the one thing that does travel, and it is not an
    /// exception to that rule: it changes how loud the worker is, never which
    /// address, which authentication or which features it serves.
    #[test]
    fn a_worker_is_told_nothing_but_which_listener_it_serves() {
        let argv = worker_argv("0.0.0.0:3389");
        for flag in [
            "--auth",
            "--bind-addr",
            "--usb",
            "--console",
            "--fixed-size",
            "--display-range",
        ] {
            assert!(
                !argv.iter().any(|a| a == flag),
                "`{flag}` reached a worker through argv"
            );
        }
    }

    /// One unusable address takes the whole start down, and leaves nothing
    /// bound behind it. A half-started supervisor looks healthy to systemd, so
    /// `Restart=on-failure` would never fire on the port that is missing.
    #[test]
    fn one_unbindable_listener_refuses_the_whole_start() {
        let occupied = TcpListener::bind("127.0.0.1:0").expect("a port to steal");
        let taken = occupied.local_addr().expect("addr").to_string();
        let free = {
            let probe = TcpListener::bind("127.0.0.1:0").expect("a free port");
            probe.local_addr().expect("addr").to_string()
        };

        let error = bind_all(&config_with(&[&free, &taken])).expect_err("refused");
        assert!(format!("{error:#}").contains(&taken), "got: {error:#}");

        TcpListener::bind(free.as_str()).expect("the first port was not left bound");
    }

    /// Two typos, one restart.
    #[test]
    fn every_bind_failure_is_reported_not_just_the_first() {
        let first = TcpListener::bind("127.0.0.1:0").expect("port");
        let second = TcpListener::bind("127.0.0.1:0").expect("port");
        let a = first.local_addr().expect("addr").to_string();
        let b = second.local_addr().expect("addr").to_string();

        let error = format!("{:#}", bind_all(&config_with(&[&a, &b])).expect_err("refused"));
        assert!(error.contains(&a) && error.contains(&b), "got: {error}");
        assert!(error.contains("cannot bind 2 of 2"), "got: {error}");
    }

    #[test]
    fn a_configuration_that_binds_cleanly_yields_one_socket_per_listener() {
        let ports: Vec<String> = core::iter::repeat_with(|| {
            let probe = TcpListener::bind("127.0.0.1:0").expect("port");
            probe.local_addr().expect("addr").to_string()
        })
        .take(2)
        .collect();
        let refs: Vec<&str> = ports.iter().map(String::as_str).collect();
        let bound = bind_all(&config_with(&refs)).expect("both bind");
        assert_eq!(bound.len(), 2);
        assert_eq!(bound[0].bind, ports[0]);
    }
}
