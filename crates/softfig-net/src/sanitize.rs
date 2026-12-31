//! Terminal control-sequence stripping (spec remote-runner §6 Logs, §12
//! "Terminal or prompt injection via logs").
//!
//! Job logs are **untrusted bytes**: a job can print ANSI escapes, OSC
//! (operating-system-command) sequences, and raw C0/C1 controls that would
//! inject into the requester's terminal or agent context. This helper strips
//! them so a log can be rendered safely. It keeps the printable characters and
//! the three whitespace controls a log legitimately uses (`\t`, `\n`, `\r`);
//! everything else — CSI (`ESC [`), OSC (`ESC ]`), other `ESC` sequences, and
//! the C0/C1 control range — is dropped. It is a byte-level state machine for
//! ASCII and a code-point-level pass for the 0x80+ range, so a UTF-8
//! continuation byte (0x80–0x9F) inside a valid sequence is never mistaken for
//! a C1 control. No regex, no allocation beyond the returned buffer, and it
//! never panics on malformed or truncated input.

/// Whether a byte is a C0 control (0x00–0x1F) or DEL (0x7F). C1 controls are
/// *not* handled here: the 0x80–0x9F range is also a UTF-8 continuation range,
/// so a byte in it is judged by [`decode_utf8`] instead of dropped outright.
#[inline]
fn is_c0_control(b: u8) -> bool {
    b < 0x20 || b == 0x7F
}

/// Decode one UTF-8 code point at `input[i..]`. Returns the code point and its
/// byte width, or `None` when the byte at `i` does not start a valid UTF-8
/// sequence (a stray continuation byte 0x80–0xBF, an overlong or surrogate
/// lead, a lead past U+10FFFF, or a sequence truncated by the buffer end).
#[inline]
fn decode_utf8(input: &[u8], i: usize) -> Option<(char, usize)> {
    let b = input[i];
    if b < 0x80 {
        return Some((b as char, 1));
    }
    let width = match b {
        0xC2..=0xDF => 2,
        0xE0..=0xEF => 3,
        0xF0..=0xF4 => 4,
        // 0x80..=0xC1 (continuation / overlong lead) and 0xF5..=0xFF (out of
        // range) never begin a valid sequence.
        _ => return None,
    };
    if i + width > input.len() {
        return None;
    }
    // `from_utf8` rejects overlong encodings, surrogates and out-of-range
    // code points, which the width/continuation check above does not cover.
    let s = std::str::from_utf8(&input[i..i + width]).ok()?;
    Some((s.chars().next()?, width))
}

/// Strip terminal control sequences from log bytes, returning a clean byte
/// vector. `\t`, `\n` and `\r` are preserved; every other control and every
/// `ESC`-introduced sequence (CSI `ESC [` / `ESC` intermediate / OSC `ESC ]`) is
/// removed. C1 controls (U+0080–U+009F) are removed at the code-point level,
/// while a 0x80–0x9F byte that is a continuation inside a valid UTF-8 sequence
/// (e.g. the "—" `E2 80 94`) is kept. Never panics on truncated or malformed
/// input.
pub fn strip_control_sequences(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    let n = input.len();
    while i < n {
        let b = input[i];
        match b {
            b'\t' | b'\n' | b'\r' => {
                out.push(b);
                i += 1;
            }
            // ESC: an escape sequence. Consume it wholesale (matched before the
            // control guard, since ESC itself is a C0 control).
            0x1B => {
                i += 1;
                // CSI: ESC [ ... final byte 0x40–0x7E.
                if i < n && input[i] == b'[' {
                    i += 1;
                    while i < n && !(0x40..=0x7E).contains(&input[i]) {
                        i += 1;
                    }
                    if i < n {
                        i += 1; // the final byte
                    }
                } else if i < n && input[i] == b']' {
                    // OSC: ESC ] ... (BEL) or ESC ] ... ESC \ .
                    i += 1;
                    while i < n {
                        let c = input[i];
                        if c == 0x07 {
                            i += 1;
                            break;
                        }
                        if c == 0x1B {
                            // possible ST: ESC \
                            if i + 1 < n && input[i + 1] == b'\\' {
                                i += 2;
                            } else {
                                i += 1;
                            }
                            break;
                        }
                        i += 1;
                    }
                } else {
                    // Other escape: ESC (intermediates 0x20–0x2F)* final 0x30–0x7E.
                    while i < n && (0x20..=0x2F).contains(&input[i]) {
                        i += 1;
                    }
                    if i < n && (0x30..=0x7E).contains(&input[i]) {
                        i += 1;
                    }
                }
            }
            // C0 control or DEL — drop (except the kept whitespace above,
            // which is already matched).
            _ if is_c0_control(b) => {
                i += 1;
            }
            // 0x80 and up: decode a UTF-8 code point. A valid one is kept
            // unless it is itself a C1 control (U+0080–U+009F); a byte that
            // does not begin a valid sequence (a raw 0x80–0x9F continuation,
            // for example) is dropped as a C1 control.
            _ if b >= 0x80 => match decode_utf8(input, i) {
                Some((cp, width)) => {
                    if (0x80..=0x9F).contains(&(cp as u32)) {
                        i += width; // a C1 control, encoded — drop
                    } else {
                        out.extend_from_slice(&input[i..i + width]);
                        i += width;
                    }
                }
                None => {
                    i += 1; // a raw continuation byte outside any UTF-8 sequence
                }
            },
            _ => {
                out.push(b);
                i += 1;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_plain_text_and_whitespace() {
        let s = b"cargo test\n  ok\ttab\r\n";
        assert_eq!(strip_control_sequences(s), s.to_vec());
    }

    #[test]
    fn strips_csi_color_codes() {
        let s = b"\x1b[31mred\x1b[0m plain";
        assert_eq!(strip_control_sequences(s), b"red plain");
    }

    #[test]
    fn strips_osc_title_and_bell() {
        let s = b"\x1b]0;title\x07hello";
        assert_eq!(strip_control_sequences(s), b"hello");
    }

    #[test]
    fn strips_osc_with_st_terminator() {
        let s = b"a\x1b]8;;http://x\x1b\\b";
        assert_eq!(strip_control_sequences(s), b"ab");
    }

    #[test]
    fn strips_other_escapes() {
        // ESC ( B — a common charset designation.
        let s = b"\x1b(Btext";
        assert_eq!(strip_control_sequences(s), b"text");
    }

    #[test]
    fn strips_c0_and_raw_c1_controls() {
        // 0x9B is a raw C1 control byte (also a UTF-8 continuation byte, but
        // with no lead byte it is outside any valid sequence, so it is dropped).
        let s = b"a\x01b\x0cc\x7fd\x9be";
        assert_eq!(strip_control_sequences(s), b"abcde");
    }

    #[test]
    fn keeps_utf8_continuation_bytes_inside_valid_sequences() {
        // Each of these strings has a 0x80–0x9F byte inside a valid multi-byte
        // sequence, which must survive: "—" (E2 80 94), "→" (E2 86 92),
        // "✓" (E2 9C 93), and a CJK run ("漢字", E6 BC A2 E5 AD 97).
        for s in ["—", "→", "✓", "漢字"] {
            assert_eq!(
                strip_control_sequences(s.as_bytes()),
                s.as_bytes(),
                "must keep {s:?}"
            );
        }
    }

    #[test]
    fn strips_encoded_c1_controls_at_the_code_point_level() {
        // U+0085 (NEL) encoded as C2 85 is a C1 control and must be dropped,
        // while the surrounding UTF-8 text is kept.
        let s = "a\u{0085}b".as_bytes().to_vec(); // a, C2 85, b
        assert_eq!(strip_control_sequences(&s), b"ab");
        // U+009B (CSI) encoded as C2 9B likewise.
        let s = "x\u{009B}y".as_bytes().to_vec();
        assert_eq!(strip_control_sequences(&s), b"xy");
    }

    #[test]
    fn drops_a_lone_continuation_byte() {
        // 0x80 with no lead byte is not a valid UTF-8 sequence — dropped.
        let s = b"a\x80b";
        assert_eq!(strip_control_sequences(s), b"ab");
    }

    #[test]
    fn truncated_sequences_do_not_panic() {
        assert_eq!(strip_control_sequences(b"\x1b"), b"");
        assert_eq!(strip_control_sequences(b"\x1b["), b"");
        assert_eq!(strip_control_sequences(b"\x1b]abc"), b"");
        assert_eq!(strip_control_sequences(b"\x1b]0;x\x1b"), b"");
        // A truncated multi-byte sequence (E2 80 then end) does not panic.
        assert_eq!(strip_control_sequences(b"\xE2\x80"), b"");
    }

    #[test]
    fn mixed_stream_is_clean() {
        let s = b"\x1b[1mBuilding\x1b[0m\n\x1b[32m   Compiling softfig\x1b[0m\r\n";
        assert_eq!(
            strip_control_sequences(s),
            b"Building\n   Compiling softfig\r\n"
        );
    }

    #[test]
    fn escape_then_utf8_are_both_handled() {
        let s = b"\x1b[32mok\x1b[0m \xE2\x80\x94 done";
        assert_eq!(strip_control_sequences(s), "ok — done".as_bytes());
    }
}
