//! What a client's keyboard events mean, worked out once for every desktop
//! this server types into (X11 through XTEST, Wayland through libei, GNOME
//! through Mutter).
//!
//! Three things need more than a lookup, because the protocol spreads them
//! over several events:
//!
//! - **Pause** is a four-event sequence ([MS-RDPBCGR] 2.2.8.1.1.3.1.1.1:
//!   CTRL with `KBDFLAGS_EXTENDED1`, then NUMLOCK). Taken one event at a time
//!   it types Ctrl and flips NumLock.
//! - **A character outside the BMP** (every emoji) arrives as two Unicode
//!   events, one per UTF-16 surrogate, and neither half is a character.
//! - **The keycode**: only the main block of scan code set 1 equals the
//!   kernel's numbers. Everything else has a number of its own.

use ironrdp_pdu::input::fast_path::SynchronizeFlags;
use ironrdp_server::KeyboardEvent;

const SCANCODE_CTRL: u8 = 0x1D;
const SCANCODE_NUM_LOCK: u8 = 0x45;

/// `KEY_*` of `linux/input-event-codes.h`.
const KEY_PAUSE: u32 = 119;
pub(crate) const KEY_CAPSLOCK: u32 = 58;
pub(crate) const KEY_NUMLOCK: u32 = 69;
pub(crate) const KEY_SCROLLLOCK: u32 = 70;

/// What to do on the desktop for a keyboard event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyAction {
    /// Press or release the key with this evdev keycode.
    Key { evdev: u32, pressed: bool },
    /// Type this character: a press and a release.
    Type(char),
    /// Release everything held and bring the locks to this state.
    Synchronize(SynchronizeFlags),
}

/// Turns one connection's keyboard events into [`KeyAction`]s.
#[derive(Debug, Default)]
pub(crate) struct KeyDecoder {
    /// CTRL came with `KBDFLAGS_EXTENDED1`; NUMLOCK completes a Pause.
    pause_started: bool,
    /// The first half of a surrogate pair, waiting for the second.
    high_surrogate: Option<u16>,
}

impl KeyDecoder {
    pub(crate) fn decode(&mut self, event: KeyboardEvent) -> Option<KeyAction> {
        let pause_started = core::mem::take(&mut self.pause_started);
        match event {
            KeyboardEvent::Extended1 { code, .. } => {
                self.pause_started = code == SCANCODE_CTRL;
                None
            }
            KeyboardEvent::Pressed { code, extended } => self.key(code, extended, pause_started, true),
            KeyboardEvent::Released { code, extended } => self.key(code, extended, pause_started, false),
            KeyboardEvent::UnicodePressed(unit) => self.unicode(unit),
            // The character is typed whole on the press. The release of the
            // first surrogate arrives before the second is pressed, so it
            // must not disturb the pair either.
            KeyboardEvent::UnicodeReleased(_) => None,
            KeyboardEvent::Synchronize(flags) => {
                self.high_surrogate = None;
                Some(KeyAction::Synchronize(flags))
            }
        }
    }

    fn key(&mut self, code: u8, extended: bool, pause_started: bool, pressed: bool) -> Option<KeyAction> {
        self.high_surrogate = None;
        let evdev = if pause_started && code == SCANCODE_NUM_LOCK && !extended {
            Some(KEY_PAUSE)
        } else {
            evdev_keycode(code, extended)
        };
        if evdev.is_none() {
            tracing::debug!(code, extended, "input: scan code with no key behind it; ignored");
        }
        evdev.map(|evdev| KeyAction::Key { evdev, pressed })
    }

    fn unicode(&mut self, unit: u16) -> Option<KeyAction> {
        let high = self.high_surrogate.take();
        let ch = match unit {
            0xD800..=0xDBFF => {
                self.high_surrogate = Some(unit);
                return None;
            }
            // The second half without the first is nobody's character.
            0xDC00..=0xDFFF => char::decode_utf16([high?, unit]).next()?.ok()?,
            _ => char::from_u32(u32::from(unit))?,
        };
        (ch != '\0').then_some(KeyAction::Type(ch))
    }
}

/// The evdev keycode of an RDP scan code (XT set 1, [MS-RDPBCGR]
/// 2.2.8.1.1.3.1.1.1), or `None` when no key has it.
pub(crate) fn evdev_keycode(code: u8, extended: bool) -> Option<u32> {
    let keycode = if extended {
        match code {
            0x10 => 165, // KEY_PREVIOUSSONG
            0x19 => 163, // KEY_NEXTSONG
            0x1C => 96,  // KEY_KPENTER
            0x1D => 97,  // KEY_RIGHTCTRL
            0x20 => 113, // KEY_MUTE
            0x21 => 140, // KEY_CALC
            0x22 => 164, // KEY_PLAYPAUSE
            0x24 => 166, // KEY_STOPCD
            0x2E => 114, // KEY_VOLUMEDOWN
            0x30 => 115, // KEY_VOLUMEUP
            0x32 => 172, // KEY_HOMEPAGE
            0x35 => 98,  // KEY_KPSLASH
            0x37 => 99,  // KEY_SYSRQ (PrintScreen)
            0x38 => 100, // KEY_RIGHTALT
            0x45 => KEY_NUMLOCK,
            0x46 => KEY_PAUSE, // Ctrl+Pause is a key of its own: Break.
            0x47 => 102, // KEY_HOME
            0x48 => 103, // KEY_UP
            0x49 => 104, // KEY_PAGEUP
            0x4B => 105, // KEY_LEFT
            0x4D => 106, // KEY_RIGHT
            0x4F => 107, // KEY_END
            0x50 => 108, // KEY_DOWN
            0x51 => 109, // KEY_PAGEDOWN
            0x52 => 110, // KEY_INSERT
            0x53 => 111, // KEY_DELETE
            0x5B => 125, // KEY_LEFTMETA
            0x5C => 126, // KEY_RIGHTMETA
            0x5D => 127, // KEY_COMPOSE (Menu)
            0x5E => 116, // KEY_POWER
            0x5F => 142, // KEY_SLEEP
            0x63 => 143, // KEY_WAKEUP
            0x65 => 217, // KEY_SEARCH
            0x66 => 156, // KEY_BOOKMARKS
            0x67 => 173, // KEY_REFRESH
            0x68 => 128, // KEY_STOP
            0x69 => 159, // KEY_FORWARD
            0x6A => 158, // KEY_BACK
            0x6B => 157, // KEY_COMPUTER
            0x6C => 155, // KEY_MAIL
            0x6D => 226, // KEY_MEDIA
            0x71 => 123, // KEY_HANJA
            0x72 => 122, // KEY_HANGEUL
            // 0x2A and 0x36 are the shifts a keyboard wraps around the
            // navigation keys for old software; nobody pressed them.
            _ => return None,
        }
    } else {
        match code {
            // The kernel numbered its main block after set 1.
            0x01..=0x53 | 0x56..=0x58 => u32::from(code),
            0x54 => 99,         // KEY_SYSRQ (Alt+PrintScreen)
            0x59 => 117,        // KEY_KPEQUAL
            0x5C => 95,         // KEY_KPJPCOMMA
            0x64..=0x6E => 183 + u32::from(code) - 0x64, // KEY_F13..KEY_F23
            0x70 => 93,         // KEY_KATAKANAHIRAGANA
            0x71 | 0xF1 => 123, // KEY_HANJA
            0x72 | 0xF2 => 122, // KEY_HANGEUL
            0x73 => 89,         // KEY_RO (Brazilian /, Japanese \)
            0x76 => 194,        // KEY_F24
            0x77 => 91,         // KEY_HIRAGANA
            0x78 => 90,         // KEY_KATAKANA
            0x79 => 92,         // KEY_HENKAN
            0x7B => 94,         // KEY_MUHENKAN
            0x7D => 124,        // KEY_YEN
            0x7E => 121,        // KEY_KPCOMMA (Brazilian)
            _ => return None,
        }
    };
    Some(keycode)
}

/// The X keycode of an evdev one: X reserves the first eight.
pub(crate) fn x_keycode(evdev: u32) -> Option<u8> {
    u8::try_from(evdev.checked_add(8)?).ok()
}

/// The X keysym that types `ch`: Latin-1 is its own keysym, the keys that
/// happen to have a control character have a function keysym, and everything
/// else lives in the Unicode range (X11 protocol, "Keysym Encoding").
pub(crate) fn keysym(ch: char) -> u32 {
    match u32::from(ch) {
        cp @ (0x20..=0x7e | 0xa0..=0xff) => cp,
        cp @ (0x08 | 0x09 | 0x0d | 0x1b) => 0xff00 | cp,
        0x0a => 0xff0d,
        cp => 0x0100_0000 | cp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(events: impl IntoIterator<Item = KeyboardEvent>) -> Vec<KeyAction> {
        let mut decoder = KeyDecoder::default();
        events.into_iter().filter_map(|event| decoder.decode(event)).collect()
    }

    fn down(code: u8) -> KeyboardEvent {
        KeyboardEvent::Pressed { code, extended: false }
    }

    fn up(code: u8) -> KeyboardEvent {
        KeyboardEvent::Released { code, extended: false }
    }

    fn key(evdev: u32, pressed: bool) -> KeyAction {
        KeyAction::Key { evdev, pressed }
    }

    /// MS-RDPBCGR 2.2.8.1.1.3.1.1.1 gives the sequence. Regression: it typed
    /// Ctrl and flipped NumLock.
    #[test]
    fn pause_is_one_key() {
        assert_eq!(
            decode([
                KeyboardEvent::Extended1 { code: 0x1D, pressed: true },
                down(0x45),
                KeyboardEvent::Extended1 { code: 0x1D, pressed: false },
                up(0x45),
            ]),
            [key(KEY_PAUSE, true), key(KEY_PAUSE, false)]
        );
    }

    #[test]
    fn numlock_and_ctrl_on_their_own_are_themselves() {
        assert_eq!(decode([down(0x45), up(0x45)]), [key(69, true), key(69, false)]);
        assert_eq!(decode([down(0x1D), down(0x45)]), [key(29, true), key(69, true)]);
    }

    /// Regression: each half was looked up as a character, found none, and
    /// the emoji vanished.
    #[test]
    fn a_surrogate_pair_is_one_character() {
        let (high, low) = (0xD83D, 0xDE00);
        assert_eq!(
            decode([
                KeyboardEvent::UnicodePressed(high),
                KeyboardEvent::UnicodeReleased(high),
                KeyboardEvent::UnicodePressed(low),
                KeyboardEvent::UnicodeReleased(low),
            ]),
            [KeyAction::Type('😀')]
        );
    }

    #[test]
    fn half_a_pair_types_nothing_and_spoils_nothing() {
        assert_eq!(decode([KeyboardEvent::UnicodePressed(0xDE00)]), []);
        assert_eq!(
            decode([
                KeyboardEvent::UnicodePressed(0xD83D),
                KeyboardEvent::UnicodePressed(u16::from(b'a')),
                KeyboardEvent::UnicodePressed(0xDE00),
            ]),
            [KeyAction::Type('a')]
        );
    }

    // Checked against the live Xvfb keymap (evdev layout, `xmodmap -pk`):
    // Up=111, Left=113, Right=114, Down=116.
    #[test]
    fn navigation_keys_have_their_own_numbers() {
        let x = |code| evdev_keycode(code, true).and_then(x_keycode);
        assert_eq!(x(0x48), Some(111)); // Up
        assert_eq!(x(0x4B), Some(113)); // Left
        assert_eq!(x(0x4D), Some(114)); // Right
        assert_eq!(x(0x50), Some(116)); // Down
        assert_eq!(x(0x1D), Some(105)); // Control_R
        assert_eq!(x(0x38), Some(108)); // AltGr
        assert_eq!(x(0x53), Some(119)); // Delete
    }

    #[test]
    fn the_main_block_keeps_its_scan_code() {
        assert_eq!(evdev_keycode(0x1E, false), Some(30)); // a
        assert_eq!(evdev_keycode(0x3A, false), Some(KEY_CAPSLOCK));
        assert_eq!(evdev_keycode(0x56, false), Some(86)); // the key beside Shift
    }

    /// Regression: these went out as the scan code plus an offset, which is
    /// some other key or none.
    #[test]
    fn media_and_international_keys_reach_their_keys() {
        assert_eq!(evdev_keycode(0x30, true), Some(115)); // volume up
        assert_eq!(evdev_keycode(0x22, true), Some(164)); // play/pause
        assert_eq!(evdev_keycode(0x64, false), Some(183)); // F13
        assert_eq!(evdev_keycode(0x6E, false), Some(193)); // F23
        assert_eq!(evdev_keycode(0x73, false), Some(89)); // Brazilian /
        assert_eq!(evdev_keycode(0x7D, false), Some(124)); // Yen
    }

    #[test]
    fn a_scan_code_without_a_key_presses_nothing() {
        assert_eq!(evdev_keycode(0x00, false), None);
        assert_eq!(evdev_keycode(0x2A, true), None, "the fake shift");
        assert_eq!(evdev_keycode(0x7F, true), None);
    }

    #[test]
    fn every_key_has_an_x_keycode() {
        for extended in [false, true] {
            for code in 0..=u8::MAX {
                if let Some(evdev) = evdev_keycode(code, extended) {
                    assert!(x_keycode(evdev).is_some(), "{code:#x} extended={extended}");
                }
            }
        }
    }

    #[test]
    fn characters_become_keysyms() {
        assert_eq!(keysym('a'), 0x61);
        assert_eq!(keysym('ó'), 0xf3);
        assert_eq!(keysym('ż'), 0x0100_017c);
        assert_eq!(keysym('😀'), 0x0101_f600);
        assert_eq!(keysym('\r'), 0xff0d);
    }
}
