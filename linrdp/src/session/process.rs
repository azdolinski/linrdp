//! Process identity and signalling for processes that are NOT our children.
//!
//! The keeper that starts a session is the parent of everything in it and
//! uses `waitpid`. An adoption keeper is not: it supervises processes started
//! by a predecessor, so it must recognise them without being related to them,
//! and stop them without reaping them.

/// The kernel's view of `pid`: its state letter (`/proc/<pid>/stat` field 3)
/// and its start time (field 22, clock ticks since boot), or `None` if the
/// process is gone.
///
/// The comm field (field 2) is parenthesised and may contain spaces and
/// parentheses — `cpd` or a renamed process — so the record is parsed from
/// its LAST closing parenthesis, not by splitting on spaces.
fn stat(pid: i32) -> Option<(char, u64)> {
    parse_stat(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

/// One `/proc/<pid>/stat` line: the state letter and the start time.
fn parse_stat(stat: &str) -> Option<(char, u64)> {
    let after_comm = stat.rsplit_once(')')?.1;
    let mut fields = after_comm.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // Fields after the comm are 3..; state is token 1, starttime (field 22)
    // is token 20.
    let start = fields.nth(18).and_then(|token| token.parse().ok())?;
    Some((state, start))
}

/// The kernel's start time of `pid`, or `None` if the process is gone.
pub(crate) fn start_ticks(pid: i32) -> Option<u64> {
    stat(pid).map(|(_, start)| start)
}

/// Whether THIS process (this pid at this start time) is still running.
///
/// A zombie is dead: it exited and only awaits reaping by its parent, which
/// for an adoption keeper's charges is somebody else entirely. Reading a
/// zombie as alive kept `stop` waiting for a disappearance it could not
/// cause — and, worse, kept a finished session looking alive.
pub(crate) fn is_alive(proc: &super::registry::Proc) -> bool {
    matches!(stat(proc.pid), Some((state, start)) if state != 'Z' && start == proc.start_ticks)
}

/// Stop a process we did not beget: ask, then insist.
///
/// [`super::keeper_main::end_session`] waits with `waitpid`, which only works
/// on children; for a stranger the only observable is `/proc/<pid>`
/// disappearing — and even that may lag if its parent is slow to reap it.
/// The deadline is therefore a courtesy wait, not a guarantee.
pub(crate) fn stop(proc: super::registry::Proc) {
    // SAFETY: signalling a pid this process verified a moment ago by its
    // start time; a pid that died in between fails harmlessly with ESRCH.
    unsafe {
        libc::kill(proc.pid, libc::SIGTERM);
    }
    for _ in 0..40 {
        if !proc.is_alive() {
            return;
        }
        std::thread::sleep(core::time::Duration::from_millis(50));
    }
    // SAFETY: as above.
    unsafe {
        libc::kill(proc.pid, libc::SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A comm with spaces and parentheses must not shift the field count:
    /// the real `/proc` has such processes, and a misparse here reads a
    /// live session as dead (or the reverse).
    #[test]
    fn start_time_survives_an_awkward_comm() {
        // A real-shaped record: 19 fields between the state and the start
        // time (ppid … itrealvalue), exactly as /proc writes them.
        let stat = "1234 (a (weird) name) S 1 1234 1234 0 -1 4194560 100 0 0 0 1 2 3 4 0 0 0 0 987654 0 0\n";
        let (state, start) = parse_stat(stat).expect("state and starttime");
        assert_eq!(state, 'S');
        assert_eq!(start, 987_654);
        assert!(parse_stat("1234 (no close paren S 1").is_none());
    }

    /// This process is alive at its own start time, and a wrong start time
    /// reads as a different process — the pid-reuse guard itself.
    #[test]
    fn a_recycled_pid_is_not_the_same_process() {
        let me = std::process::id().try_into().expect("pid fits i32");
        let proc = super::super::registry::Proc::of(me).expect("this process has a start time");
        assert!(proc.is_alive());

        let impostor = super::super::registry::Proc {
            pid: me,
            start_ticks: proc.start_ticks.wrapping_add(1),
        };
        assert!(!impostor.is_alive(), "same pid, different process");
    }

    /// Stopping a stranger works without waitpid: a spawned `sleep` is gone
    /// from /proc afterwards (the test reaps it to keep no zombie).
    #[test]
    fn stopping_a_stranger_ends_it() {
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn sleep");
        let pid = child.id().try_into().expect("pid fits i32");
        let proc = super::super::registry::Proc::of(pid).expect("the child has a start time");

        stop(proc);
        assert!(!proc.is_alive(), "the process is gone from /proc");
        let _ = child.wait();
    }
}
