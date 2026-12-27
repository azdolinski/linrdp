//! Input injection: keyboard and mouse events from the RDP client are fed
//! into the X11 server via XTEST (x11rb, pure Rust — no external binaries),
//! so the remote desktop reacts exactly like a local console session.

use std::sync::Arc;

use anyhow::Context as _;
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::ConnectionExt as _;
use x11rb::protocol::xtest::ConnectionExt as _;

use ironrdp_pdu::input::fast_path::SynchronizeFlags;
use ironrdp_server::{KeyboardEvent, MouseButton, MouseEvent, RdpServerInputHandler};

use crate::keys::{KEY_CAPSLOCK, KEY_NUMLOCK, KEY_SCROLLLOCK, KeyAction, KeyDecoder, keysym, x_keycode};

// XTEST FakeInput event types (X.Org xtest protocol).
const FAKE_KEY_PRESS: u8 = 2;
const FAKE_KEY_RELEASE: u8 = 3;
const FAKE_BUTTON_PRESS: u8 = 4;
const FAKE_BUTTON_RELEASE: u8 = 5;
const FAKE_MOTION: u8 = 6;
// XTEST uses a special device id for synthesized input.
const XTEST_DEVICE_ID: u8 = 0;

#[derive(Debug)]
pub(crate) struct X11InputHandler {
    conn: Arc<x11rb::rust_connection::RustConnection>,
    root: u32,
    /// Keycode remapped on the fly for TS_UNICODE injection (MS-RDPBCGR
    /// 2.2.8.1.1.3.1.1.4): discovered lazily as a keycode with no keysyms
    /// bound, then pointed at the needed Unicode keysym before each
    /// press/release pair.
    unicode_keycode: Option<u8>,
    /// Turns the client's keyboard events into keys and characters.
    decoder: KeyDecoder,
    /// Rate limit for reconnect attempts while the X server is down, so a
    /// client streaming mouse moves cannot turn into a log/reconnect storm.
    last_reconnect_attempt: Option<std::time::Instant>,
}

impl X11InputHandler {
    pub(crate) fn connect() -> anyhow::Result<Self> {
        // Through the session gate: injecting input into the ambient display
        // would type into another user's desktop.
        let (conn, screen_num) = crate::session::gate::connect()?;
        Self::on(conn, screen_num)
    }

    fn on(conn: x11rb::rust_connection::RustConnection, screen_num: usize) -> anyhow::Result<Self> {
        let root = conn.setup().roots.get(screen_num).context("no X screen")?.root;
        let mut handler = Self {
            conn: Arc::new(conn),
            root,
            unicode_keycode: None,
            decoder: KeyDecoder::default(),
            last_reconnect_attempt: None,
        };
        // A previous linrdp process killed while a key was held left that
        // key pressed in the X server forever (auto-repeat included) —
        // clean the slate before serving the first session.
        handler.release_all();
        Ok(handler)
    }

    /// The desktop X server (Xvfb) is a separate systemd unit that can crash
    /// and come back at any moment — requests against the stale socket all
    /// fail, which the user experiences as a frozen picture that ignores
    /// every click and keystroke. Re-establish the connection on demand; the
    /// caller retries the event once when this succeeds. Rate-limited to one
    /// attempt per second while the X server stays unreachable.
    fn reconnect(&mut self) -> bool {
        if let Some(last) = self.last_reconnect_attempt {
            if last.elapsed() < std::time::Duration::from_secs(1) {
                return false;
            }
        }
        self.last_reconnect_attempt = Some(std::time::Instant::now());
        // Through the session gate: injecting input into the ambient display
        // would type into another user's desktop. An unbound worker simply
        // fails to reconnect rather than reaching for the shared one.
        let Ok(display_name) = crate::session::gate::display_name() else {
            return false;
        };
        match x11rb::rust_connection::RustConnection::connect(Some(display_name.as_str())) {
            Ok((conn, screen_num)) => {
                let Some(screen) = conn.setup().roots.get(screen_num) else {
                    return false;
                };
                self.root = screen.root;
                self.conn = Arc::new(conn);
                // Fresh server = fresh keyboard mapping: the scratch keycode
                // must be rediscovered before the next TS_UNICODE event.
                self.unicode_keycode = None;
                tracing::warn!("X server connection for input was dead — reconnected");
                // Also clear any key state on the (new) server, just in case
                // it retained state across a restart.
                self.release_all();
                true
            }
            Err(_) => false,
        }
    }

    /// Find a keycode with no keysyms bound anywhere (NoSymbol in every
    /// group) — safe to remap for Unicode injection.
    fn find_free_keycode(&self) -> Option<u8> {
        let setup = self.conn.setup();
        let min = setup.min_keycode;
        let max = setup.max_keycode;
        let count = max - min + 1;
        let reply = self
            .conn
            .get_keyboard_mapping(min, count)
            .ok()?
            .reply()
            .ok()?;
        let per_keycode = usize::from(reply.keysyms_per_keycode.max(1));
        for (i, chunk) in reply.keysyms.chunks(per_keycode).enumerate() {
            if chunk.iter().all(|&sym| sym == 0) {
                return Some(min + i as u8);
            }
        }
        None
    }

    /// TS_UNICODE (MS-RDPBCGR 2.2.8.1.1.3.1.1.4): remap the scratch keycode
    /// to the character's keysym and press it.
    fn send_unicode(&mut self, ch: char) {
        let keysym = keysym(ch);

        if self.unicode_keycode.is_none() {
            self.unicode_keycode = self.find_free_keycode();
            if let Some(kc) = self.unicode_keycode {
                tracing::debug!(keycode = kc, "using keycode for TS_UNICODE injection");
            } else {
                tracing::warn!("no free keycode for TS_UNICODE injection; unicode input dropped");
            }
        }
        let Some(keycode) = self.unicode_keycode else { return };

        if let Err(e) = self
            .conn
            .change_keyboard_mapping(1, keycode, 1, &[keysym])
        {
            tracing::warn!(error = %e, "ChangeKeyboardMapping failed for unicode input");
            return;
        }
        // Wait for the mapping change to land before synthesizing the key.
        let _ = x11rb::wrapper::ConnectionExt::sync(self.conn.as_ref());
        self.fake_key(keycode, true);
        self.fake_key(keycode, false);
    }

    /// Release every key and button the X server holds down.
    ///
    /// The server is asked what is held rather than this connection's own
    /// record: what has to go includes keys pressed by an earlier linrdp
    /// process that was killed, or by a connection that dropped mid-press.
    /// Nobody will ever send their release, and X auto-repeats them forever.
    ///
    /// Releasing a key somebody at the machine is physically holding does
    /// nothing: XTEST has a keyboard and a pointer of its own.
    fn release_all(&mut self) {
        let held = match self.held() {
            Ok(held) => held,
            Err(error) => {
                tracing::debug!(error = format!("{error:#}"), "cannot ask the X server what is held");
                return;
            }
        };
        if held.is_empty() {
            return;
        }
        tracing::debug!(keys = ?held.keys, buttons = ?held.buttons, "releasing what is held down");
        for keycode in held.keys {
            self.send(FAKE_KEY_RELEASE, keycode);
        }
        for button in held.buttons {
            self.send(FAKE_BUTTON_RELEASE, button);
        }
        // Until the server has answered, not merely until it is written: the
        // connection may be closed next, and X drops what it has not read.
        let _ = x11rb::wrapper::ConnectionExt::sync(self.conn.as_ref());
    }

    fn held(&self) -> anyhow::Result<Held> {
        let keys = self.conn.query_keymap()?.reply()?.keys;
        let pointer = self.conn.query_pointer(self.root)?.reply()?;
        Ok(Held {
            keys: held_keycodes(&keys),
            buttons: held_buttons(u16::from(pointer.mask)),
        })
    }

    /// TS_SYNC_FLAGS (2.2.8.1.1.3.1.1.5): the client says what its keyboard
    /// looks like now. Release what is held — a lost key release must not
    /// leave a key stuck — then press each lock key whose state differs.
    fn synchronize(&mut self, want: SynchronizeFlags) {
        self.release_all();
        let differing = match self.differing_locks(want) {
            Ok(differing) => differing,
            // Without the real state a press is as likely to break the lock
            // as to fix it.
            Err(error) => {
                tracing::debug!(error = format!("{error:#}"), "cannot read the lock keys' state; left as they are");
                return;
            }
        };
        for keycode in differing {
            self.fake_key(keycode, true);
            self.fake_key(keycode, false);
        }
    }

    /// The lock keys whose state in the X server is not the one in `want`.
    fn differing_locks(&self, want: SynchronizeFlags) -> anyhow::Result<Vec<u8>> {
        let mask = u16::from(self.conn.query_pointer(self.root)?.reply()?.mask);
        let modifiers = self.conn.get_modifier_mapping()?.reply()?;
        let per_modifier = usize::from(modifiers.keycodes_per_modifier());
        Ok([
            (SynchronizeFlags::CAPS_LOCK, KEY_CAPSLOCK),
            (SynchronizeFlags::NUM_LOCK, KEY_NUMLOCK),
            (SynchronizeFlags::SCROLL_LOCK, KEY_SCROLLLOCK),
        ]
        .into_iter()
        .filter_map(|(flag, evdev)| {
            let keycode = x_keycode(evdev)?;
            let bit = lock_modifier(&modifiers.keycodes, per_modifier, keycode)?;
            (want.contains(flag) != (mask & bit != 0)).then_some(keycode)
        })
        .collect())
    }

    /// One XTEST key or button event, with no retry.
    fn send(&self, kind: u8, detail: u8) {
        if let Err(error) = self.conn.xtest_fake_input(kind, detail, 0, self.root, 0, 0, XTEST_DEVICE_ID) {
            tracing::debug!(%error, kind, detail, "XTEST release failed");
        }
    }

    fn fake_key(&mut self, keycode: u8, pressed: bool) {
        let ty = if pressed { FAKE_KEY_PRESS } else { FAKE_KEY_RELEASE };
        let err = match self.conn.xtest_fake_input(ty, keycode, 0, self.root, 0, 0, XTEST_DEVICE_ID) {
            Ok(_) => None,
            Err(e) => Some(e),
        };
        if let Some(e) = err {
            tracing::warn!(error = %e, keycode, "XTEST key event failed");
            if self.reconnect() {
                let _ = self.conn.xtest_fake_input(ty, keycode, 0, self.root, 0, 0, XTEST_DEVICE_ID);
            }
        }
    }

    fn fake_button(&mut self, button: u8, pressed: bool) {
        let ty = if pressed { FAKE_BUTTON_PRESS } else { FAKE_BUTTON_RELEASE };
        let err = match self.conn.xtest_fake_input(ty, button, 0, self.root, 0, 0, XTEST_DEVICE_ID) {
            Ok(_) => None,
            Err(e) => Some(e),
        };
        if let Some(e) = err {
            tracing::warn!(error = %e, button, "XTEST button event failed");
            if self.reconnect() {
                let _ = self.conn.xtest_fake_input(ty, button, 0, self.root, 0, 0, XTEST_DEVICE_ID);
            }
        }
    }

    /// Move the pointer by a delta: XTEST's MotionNotify with `detail` set
    /// is relative to where the pointer is.
    fn fake_relative_motion(&mut self, dx: i32, dy: i32) {
        let (detail, mx, my) = relative_motion(dx, dy);
        let err = self
            .conn
            .xtest_fake_input(FAKE_MOTION, detail, 0, self.root, mx, my, XTEST_DEVICE_ID)
            .err();
        if let Some(e) = err {
            tracing::warn!(error = %e, "XTEST relative motion failed");
            if self.reconnect() {
                let _ = self
                    .conn
                    .xtest_fake_input(FAKE_MOTION, detail, 0, self.root, mx, my, XTEST_DEVICE_ID);
            }
        }
    }

    fn fake_motion(&mut self, x: u16, y: u16) {
        let (mx, my) = (i16::try_from(x).unwrap_or(i16::MAX), i16::try_from(y).unwrap_or(i16::MAX));
        let err = match self.conn.xtest_fake_input(FAKE_MOTION, 0, 0, self.root, mx, my, XTEST_DEVICE_ID) {
            Ok(_) => None,
            Err(e) => Some(e),
        };
        if let Some(e) = err {
            tracing::warn!(error = %e, "XTEST motion failed");
            if self.reconnect() {
                let _ = self.conn.xtest_fake_input(FAKE_MOTION, 0, 0, self.root, mx, my, XTEST_DEVICE_ID);
            }
        }
    }
}

impl RdpServerInputHandler for X11InputHandler {
    fn keyboard(&mut self, event: KeyboardEvent) {
        tracing::debug!(?event, "input: keyboard");
        match self.decoder.decode(event) {
            Some(KeyAction::Key { evdev, pressed }) => {
                if let Some(keycode) = x_keycode(evdev) {
                    self.fake_key(keycode, pressed);
                }
            }
            Some(KeyAction::Type(ch)) => self.send_unicode(ch),
            Some(KeyAction::Synchronize(flags)) => self.synchronize(flags),
            None => {}
        }
        let _ = self.conn.flush();
    }

    fn mouse(&mut self, event: MouseEvent) {
        tracing::debug!(?event, "input: mouse");
        match event {
            MouseEvent::Move { x, y } => self.fake_motion(x, y),
            MouseEvent::Button { x, y, button, pressed } => {
                self.fake_motion(x, y);
                if let Some(b) = x_button(button) {
                    self.fake_button(b, pressed);
                }
            }
            // The server advertises INPUT_FLAG_MOUSE_RELATIVE (MS-RDPBCGR
            // 2.2.7.1.6), so a client may send relative pointer events
            // (2.2.8.1.1.3.1.1.7). A relative button event happens at the
            // position its delta leads to.
            MouseEvent::RelMove { x, y } => self.fake_relative_motion(x, y),
            MouseEvent::ButtonRel { x, y, button, pressed } => {
                self.fake_relative_motion(x, y);
                if let Some(b) = x_button(button) {
                    self.fake_button(b, pressed);
                }
            }
            MouseEvent::VerticalScroll { value } => {
                // `value` is wheel-rotation units — 120 per notch
                // (MS-RDPBCGR 2.2.8.1.1.3.1.1.2, same convention KRdp feeds
                // into PipeWire). mstsc sends ±120; anything smaller is a
                // high-resolution device and still deserves one click.
                // Positive = wheel up (button 4), negative = down (5).
                let steps = (value.unsigned_abs() / 120).max(1);
                let b = if value >= 0 { 4 } else { 5 };
                for _ in 0..steps {
                    self.fake_button(b, true);
                    self.fake_button(b, false);
                }
            }
            MouseEvent::HorizontalScroll { value } => {
                let steps = (value.unsigned_abs() / 120).max(1);
                let b = if value >= 0 { 7 } else { 6 };
                for _ in 0..steps {
                    self.fake_button(b, true);
                    self.fake_button(b, false);
                }
            }
            MouseEvent::Scroll { .. } => {}
            _ => {}
        }
        let _ = self.conn.flush();
    }
}

impl Drop for X11InputHandler {
    /// The session outlives this connection: a key held at the moment the
    /// client vanished would repeat in it until somebody connects again.
    fn drop(&mut self) {
        self.release_all();
    }
}

/// What the X server holds down.
struct Held {
    keys: Vec<u8>,
    buttons: Vec<u8>,
}

impl Held {
    fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.buttons.is_empty()
    }
}

/// The keycodes set in a QueryKeymap bitmap: byte N holds keycodes 8N to
/// 8N + 7, lowest bit first.
fn held_keycodes(bitmap: &[u8; 32]) -> Vec<u8> {
    (0..=u8::MAX)
        .filter(|keycode| bitmap[usize::from(keycode / 8)] & (1 << (keycode % 8)) != 0)
        .collect()
}

/// The buttons in a KEYBUTMASK: the five core buttons sit above the eight
/// modifiers.
fn held_buttons(mask: u16) -> Vec<u8> {
    (1..=5).filter(|button| mask & (0x80 << button) != 0).collect()
}

/// The modifier bit `keycode` controls, going by the server's modifier map
/// (eight rows, Shift to Mod5). `None` when it controls none that locks: a
/// CapsLock turned into Ctrl has no state to bring in line, and neither has
/// ScrollLock on most layouts.
fn lock_modifier(map: &[u8], per_modifier: usize, keycode: u8) -> Option<u16> {
    if per_modifier == 0 {
        return None;
    }
    let row = map.chunks(per_modifier).position(|row| row.contains(&keycode))?;
    const SHIFT: usize = 0;
    const CONTROL: usize = 2;
    (row != SHIFT && row != CONTROL && row < 8).then(|| 1 << row)
}

/// X numbers the wheel's directions 4 to 7, so the side buttons come after.
fn x_button(button: MouseButton) -> Option<u8> {
    match button {
        MouseButton::Left => Some(1),
        MouseButton::Middle => Some(2),
        MouseButton::Right => Some(3),
        MouseButton::X1 => Some(8),
        MouseButton::X2 => Some(9),
        _ => None,
    }
}

/// XTEST FakeInput arguments for a relative MotionNotify: `detail` 1 makes
/// rootX and rootY a delta, and each fits an INT16.
fn relative_motion(dx: i32, dy: i32) -> (u8, i16, i16) {
    let int16 = |delta: i32| i16::try_from(delta.clamp(i32::from(i16::MIN), i32::from(i16::MAX))).unwrap_or_default();
    (1, int16(dx), int16(dy))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn a_relative_motion_is_a_delta_that_fits_int16() {
        assert_eq!(super::relative_motion(5, -7), (1, 5, -7));
        assert_eq!(super::relative_motion(i32::MAX, i32::MIN), (1, i16::MAX, i16::MIN));
    }

    #[test]
    fn held_keys_and_buttons_are_read_from_the_masks() {
        let mut bitmap = [0u8; 32];
        bitmap[8] = 0b0000_0001; // Alt_L, keycode 64
        bitmap[31] = 0b1000_0000;
        assert_eq!(held_keycodes(&bitmap), [64, 255]);
        assert_eq!(held_buttons(0x0100 | 0x0400 | 0x0010), [1, 3]);
    }

    #[test]
    fn a_lock_key_is_found_in_the_modifier_map() {
        // Two keycodes per modifier: Lock holds 66, Mod2 holds 77, and a
        // remapped CapsLock would sit in the Control row.
        let mut map = [0u8; 16];
        map[2] = 66;
        map[8] = 77;
        assert_eq!(lock_modifier(&map, 2, 66), Some(0x02));
        assert_eq!(lock_modifier(&map, 2, 77), Some(0x10));
        assert_eq!(lock_modifier(&map, 2, 78), None);
        map[2] = 0;
        map[4] = 66;
        assert_eq!(lock_modifier(&map, 2, 66), None);
    }

    #[test]
    fn side_buttons_come_after_the_wheel() {
        assert_eq!(x_button(MouseButton::X1), Some(8));
        assert_eq!(x_button(MouseButton::X2), Some(9));
    }

    /// A private X server with nothing on it, or `None` where Xvfb is not
    /// installed.
    pub(crate) struct Xvfb(std::process::Child, String);

    impl Xvfb {
        pub(crate) fn start(screen: &str) -> Option<Self> {
            use std::io::BufRead as _;
            use std::process::{Command, Stdio};

            // The server picks a free display and writes its number to fd 1.
            let mut child = Command::new("Xvfb")
                .args(["-displayfd", "1", "-screen", "0", screen, "-nolisten", "tcp"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .ok()?;
            let mut line = String::new();
            std::io::BufReader::new(child.stdout.take()?).read_line(&mut line).ok()?;
            Some(Self(child, format!(":{}", line.trim())))
        }

        pub(crate) fn name(&self) -> &str {
            &self.1
        }

        pub(crate) fn connect(&self) -> (x11rb::rust_connection::RustConnection, usize) {
            x11rb::rust_connection::RustConnection::connect(Some(&self.1)).expect("connect")
        }

        fn handler(&self) -> X11InputHandler {
            let (conn, screen) = self.connect();
            X11InputHandler::on(conn, screen).expect("handler")
        }
    }

    impl Drop for Xvfb {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn mask(handler: &X11InputHandler) -> u16 {
        u16::from(handler.conn.query_pointer(handler.root).expect("send").reply().expect("reply").mask)
    }

    const ALT: u8 = 0x38;
    const NUM: u16 = 0x10;
    const CAPS: u16 = 0x02;

    /// Regression: "release everything" was an XTEST event with keycode 0,
    /// which the X server refuses with BadValue, so nothing was released.
    #[test]
    fn what_an_earlier_connection_held_is_released() {
        let Some(server) = Xvfb::start("640x480x24") else { return };
        let mut earlier = server.handler();
        earlier.keyboard(KeyboardEvent::Pressed { code: ALT, extended: false });
        earlier.mouse(MouseEvent::Button { x: 5, y: 5, button: MouseButton::Left, pressed: true });
        let held = earlier.held().expect("held");
        assert_eq!((held.keys, held.buttons), (vec![64], vec![1]));

        // As if its process was killed: nothing of it runs any more.
        let gone = std::mem::ManuallyDrop::new(earlier);
        let next = server.handler();
        assert!(next.held().expect("held").is_empty());
        drop(std::mem::ManuallyDrop::into_inner(gone));
    }

    #[test]
    fn a_connection_that_ends_leaves_nothing_held() {
        let Some(server) = Xvfb::start("640x480x24") else { return };
        let watcher = server.handler();
        let mut client = server.handler();
        client.keyboard(KeyboardEvent::Pressed { code: ALT, extended: false });
        // Nothing orders the requests of two connections, so each state is
        // waited for.
        let becomes = |empty: bool| {
            (0..100).any(|_| {
                std::thread::sleep(std::time::Duration::from_millis(10));
                watcher.held().expect("held").is_empty() == empty
            })
        };
        assert!(becomes(false), "the key is down");
        drop(client);
        assert!(becomes(true), "still held: {:?}", watcher.held().expect("held").keys);
    }

    /// Regression: the toggle went by what this connection believed, which
    /// started as "off" on every connect and never saw the key itself. A
    /// reconnect with NumLock on turned it off.
    #[test]
    fn locks_follow_the_client_whatever_state_they_are_in() {
        let Some(server) = Xvfb::start("640x480x24") else { return };
        let mut first = server.handler();
        first.keyboard(KeyboardEvent::Synchronize(SynchronizeFlags::NUM_LOCK));
        assert_eq!(mask(&first) & (NUM | CAPS), NUM);
        drop(first);

        let mut second = server.handler();
        second.keyboard(KeyboardEvent::Synchronize(SynchronizeFlags::NUM_LOCK));
        assert_eq!(mask(&second) & (NUM | CAPS), NUM, "already on: left on");

        // CapsLock pressed as a key, then the client says it is off.
        second.keyboard(KeyboardEvent::Pressed { code: 0x3A, extended: false });
        second.keyboard(KeyboardEvent::Released { code: 0x3A, extended: false });
        assert_eq!(mask(&second) & (NUM | CAPS), NUM | CAPS);
        second.keyboard(KeyboardEvent::Synchronize(SynchronizeFlags::empty()));
        assert_eq!(mask(&second) & (NUM | CAPS), 0);
    }
}
