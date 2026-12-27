//! Auto-reconnect cookies that outlive the worker that sent them.
//!
//! [MS-RDPBCGR] 5.5: the server gives a logged-on client 16 random bytes, and
//! a client whose link broke proves with them that it is the one that was
//! connected, so its user is not asked for the password again. Every
//! connection here is a process of its own, so the cookie is kept in the
//! root-only state directory, one file per account.
//!
//! A cookie resumes a session, it never starts one, and it stops working when
//! another client takes the desktop over (that client's cookie replaces it),
//! when the session ends, and when it is old.

use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ironrdp_server::{AutoReconnectStore, ClientAutoReconnect, ServerAutoReconnect};

use super::router::PendingIdentity;

/// The server replaces the cookie of a live connection every hour, so one
/// older than this belongs to a connection that ended long ago. Reconnecting
/// is for a link that broke, not for coming back the next day.
const VALID_FOR: Duration = Duration::from_secs(2 * 60 * 60);

pub(crate) struct CookieStore {
    state_dir: PathBuf,
    /// The slots sessions may occupy.
    range: std::ops::RangeInclusive<u16>,
    /// Where a redeemed cookie says whose desktop this connection gets.
    pending: Arc<PendingIdentity>,
}

impl CookieStore {
    pub(crate) fn new(
        state_dir: PathBuf,
        range: std::ops::RangeInclusive<u16>,
        pending: Arc<PendingIdentity>,
    ) -> Self {
        Self { state_dir, range, pending }
    }

    fn path(&self, logon_id: u32) -> PathBuf {
        self.state_dir.join(format!("reconnect-{logon_id}"))
    }

    fn write(&self, cookies: &[&ServerAutoReconnect], at: SystemTime) -> anyhow::Result<()> {
        use std::io::Write as _;

        let Some(newest) = cookies.first() else { return Ok(()) };
        let mut body = format!("issued={}\n", at.duration_since(UNIX_EPOCH)?.as_secs());
        for cookie in cookies {
            body.push_str(&format!("cookie={}\n", hex(&cookie.random_bits)));
        }
        // Written aside and renamed, so a worker reading at this moment sees
        // the old file or the new one.
        let path = self.path(newest.logon_id);
        let aside = path.with_extension(format!("{}.tmp", std::process::id()));
        let _ = std::fs::remove_file(&aside);
        let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&aside)?;
        file.write_all(body.as_bytes())?;
        std::fs::rename(&aside, &path)?;
        Ok(())
    }

    /// Whether `packet` was made from a cookie in force at `now`.
    fn verifies(&self, packet: &ClientAutoReconnect, now: SystemTime) -> bool {
        let Ok(body) = std::fs::read_to_string(self.path(packet.logon_id)) else {
            return false;
        };
        let issued = body
            .lines()
            .find_map(|line| line.strip_prefix("issued="))
            .and_then(|at| at.parse().ok())
            .map(|at| UNIX_EPOCH + Duration::from_secs(at));
        // A clock set back makes the age unknowable, which is not young.
        if !issued.is_some_and(|issued| now.duration_since(issued).is_ok_and(|age| age <= VALID_FOR)) {
            return false;
        }
        body.lines()
            .filter_map(|line| unhex(line.strip_prefix("cookie=")?))
            .any(|random_bits| {
                packet.verify(&ServerAutoReconnect {
                    logon_id: packet.logon_id,
                    random_bits,
                })
            })
    }
}

impl AutoReconnectStore for CookieStore {
    fn save(&self, current: &ServerAutoReconnect, previous: Option<&ServerAutoReconnect>) -> bool {
        let cookies: Vec<_> = core::iter::once(current).chain(previous).collect();
        match self.write(&cookies, SystemTime::now()) {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(error = format!("{error:#}"), "cannot save the auto-reconnect cookie");
                false
            }
        }
    }

    fn redeem(&self, packet: &ClientAutoReconnect) -> bool {
        // CredSSP already said who this is, with a password.
        if self.pending.peek().is_some() || !self.verifies(packet, SystemTime::now()) {
            return false;
        }
        // The logon id is the account's uid.
        let Some(user) = super::privilege::user_name(packet.logon_id) else {
            return false;
        };
        if let Err(error) = crate::auth::authorize_reconnect(&user) {
            tracing::warn!(error = format!("{error:#}"), "a valid auto-reconnect cookie, but the account may not log in");
            return false;
        }
        if super::attach_live(&self.state_dir, &user, self.range.clone()).is_none() {
            tracing::info!(user, "a valid auto-reconnect cookie, but the session is over");
            return false;
        }
        tracing::info!(user, "resuming the session with an auto-reconnect cookie");
        self.pending.record_reconnect(&user);
        true
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.is_ascii() {
        return None;
    }
    let mut bytes = [0; 16];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn store(name: &str) -> (Self, CookieStore) {
            let path = std::env::temp_dir().join(format!("linrdp-reconnect-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("dir");
            let store = CookieStore::new(path.clone(), 10..=20, Arc::new(PendingIdentity::default()));
            (Self(path), store)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn cookie(byte: u8) -> ServerAutoReconnect {
        ServerAutoReconnect {
            logon_id: 1000,
            random_bits: [byte; 16],
        }
    }

    fn packet(byte: u8) -> ClientAutoReconnect {
        ClientAutoReconnect::from_server_cookie(&cookie(byte))
    }

    #[test]
    fn a_later_worker_accepts_the_last_two_cookies_and_no_others() {
        use std::os::unix::fs::PermissionsExt as _;

        let (dir, store) = Dir::store("two");
        let now = SystemTime::now();
        assert!(!store.verifies(&packet(1), now), "nothing was ever issued");

        assert!(store.save(&cookie(1), None));
        assert!(store.save(&cookie(2), Some(&cookie(1))));
        assert!(store.verifies(&packet(2), now));
        assert!(store.verifies(&packet(1), now), "the client may not have received the new one");
        assert!(!store.verifies(&packet(3), now));

        let mode = std::fs::metadata(dir.0.join("reconnect-1000")).expect("file").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    /// The client that lost the desktop must not evict the one that took it.
    #[test]
    fn a_takeover_ends_the_earlier_clients_cookie() {
        let (_dir, store) = Dir::store("takeover");
        assert!(store.save(&cookie(1), None));
        assert!(store.save(&cookie(2), None));
        assert!(!store.verifies(&packet(1), SystemTime::now()));
    }

    #[test]
    fn an_old_cookie_is_refused() {
        let (_dir, store) = Dir::store("old");
        let now = SystemTime::now();
        store.write(&[&cookie(1)], now).expect("write");
        assert!(store.verifies(&packet(1), now + Duration::from_secs(60 * 60)));
        assert!(!store.verifies(&packet(1), now + VALID_FOR + Duration::from_secs(2)));
        assert!(!store.verifies(&packet(1), now - Duration::from_secs(60)), "the clock went back");
    }

    #[test]
    fn an_identity_from_credssp_is_not_replaced() {
        let (_dir, store) = Dir::store("identity");
        assert!(store.save(&cookie(1), None));
        store.pending.record("ala", "secret");
        assert!(!store.redeem(&packet(1)));
        assert_eq!(store.pending.peek().as_deref(), Some("ala"));
    }
}
