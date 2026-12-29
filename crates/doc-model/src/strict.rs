// SPDX-License-Identifier: Apache-2.0
//! A strict JSON check before any JSON parser sees the bytes: valid UTF-8 without a BOM, no repeated
//! key in an object, nesting at most [`MAX_DEPTH`], numbers only as integers below 2^63 in absolute value, nothing after
//! the value. Limits are checked while reading, before anything is allocated for the value.

/// The deepest nesting of arrays and objects.
pub const MAX_DEPTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(pub &'static str);

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
}

type R<T> = Result<T, Refused>;

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.at).copied()
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.at += 1;
        }
    }

    fn expect(&mut self, b: u8) -> R<()> {
        if self.peek() == Some(b) {
            self.at += 1;
            Ok(())
        } else {
            Err(Refused("unexpected byte"))
        }
    }

    fn value(&mut self, depth: usize) -> R<()> {
        self.space();
        match self.peek() {
            Some(b'{') => self.object(depth + 1),
            Some(b'[') => self.array(depth + 1),
            Some(b'"') => self.string().map(|_| ()),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(b't') => self.word(b"true"),
            Some(b'f') => self.word(b"false"),
            Some(b'n') => self.word(b"null"),
            _ => Err(Refused("not a value")),
        }
    }

    fn word(&mut self, w: &[u8]) -> R<()> {
        if self.s.get(self.at..self.at + w.len()) == Some(w) {
            self.at += w.len();
            Ok(())
        } else {
            Err(Refused("not a value"))
        }
    }

    fn number(&mut self) -> R<()> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        let digits = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        let n = self.at - digits;
        if n == 0 || (n > 1 && self.s[digits] == b'0') {
            return Err(Refused("number"));
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(Refused("only integers"));
        }
        // |value| < 2^63: at most 19 digits and not above 9223372036854775807.
        let text = std::str::from_utf8(&self.s[digits..self.at]).map_err(|_| Refused("number"))?;
        if n > 19 || text.parse::<u64>().map_or(true, |v| v > i64::MAX as u64) {
            return Err(Refused("integer out of range"));
        }
        let _ = start;
        Ok(())
    }

    /// A string; returns its decoded text for key comparison.
    fn string(&mut self) -> R<String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let b = self.peek().ok_or(Refused("unterminated string"))?;
            match b {
                b'"' => {
                    self.at += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.at += 1;
                    let e = self.peek().ok_or(Refused("escape"))?;
                    self.at += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let c = if (0xD800..0xDC00).contains(&hi) {
                                self.expect(b'\\')?;
                                self.expect(b'u')?;
                                let lo = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&lo) {
                                    return Err(Refused("lone surrogate"));
                                }
                                char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))
                            } else {
                                char::from_u32(hi)
                            };
                            out.push(c.ok_or(Refused("lone surrogate"))?);
                        }
                        _ => return Err(Refused("escape")),
                    }
                }
                0x00..=0x1F => return Err(Refused("control character in a string")),
                _ => {
                    // The bytes are valid UTF-8 (checked first): take the whole character.
                    let len = match b {
                        0x00..=0x7F => 1,
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        _ => 4,
                    };
                    let ch = std::str::from_utf8(&self.s[self.at..self.at + len]).map_err(|_| Refused("utf-8"))?;
                    out.push_str(ch);
                    self.at += len;
                }
            }
        }
    }

    fn hex4(&mut self) -> R<u32> {
        let h = self.s.get(self.at..self.at + 4).ok_or(Refused("escape"))?;
        let h = std::str::from_utf8(h).map_err(|_| Refused("escape"))?;
        let v = u32::from_str_radix(h, 16).map_err(|_| Refused("escape"))?;
        self.at += 4;
        Ok(v)
    }

    fn object(&mut self, depth: usize) -> R<()> {
        if depth > MAX_DEPTH {
            return Err(Refused("too deep"));
        }
        self.expect(b'{')?;
        let mut keys = std::collections::HashSet::new();
        self.space();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(());
        }
        loop {
            self.space();
            let key = self.string()?;
            if !keys.insert(key) {
                return Err(Refused("repeated key"));
            }
            self.space();
            self.expect(b':')?;
            self.value(depth)?;
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(Refused("object")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> R<()> {
        if depth > MAX_DEPTH {
            return Err(Refused("too deep"));
        }
        self.expect(b'[')?;
        self.space();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(());
        }
        loop {
            self.value(depth)?;
            self.space();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err(Refused("array")),
            }
        }
    }
}

/// Checks bytes as strict JSON.
pub fn check(bytes: &[u8]) -> Result<(), Refused> {
    std::str::from_utf8(bytes).map_err(|_| Refused("not UTF-8"))?;
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(Refused("byte order mark"));
    }
    let mut r = Reader { s: bytes, at: 0 };
    r.value(0)?;
    r.space();
    if r.at != bytes.len() {
        return Err(Refused("bytes after the value"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::check;

    #[test]
    fn strict_json() {
        assert!(check("{\"a\":[1,-2,{\"b\":null}],\"c\":\"\\u00e9\\ud83d\\ude00 é😀\"}".as_bytes()).is_ok());
        assert!(check(br#"{"a":1,"a":2}"#).is_err(), "repeated key");
        assert!(check(br#"{"a":1.5}"#).is_err(), "fraction");
        assert!(check(br#"{"a":1e3}"#).is_err(), "exponent");
        assert!(check(br#"{"a":9223372036854775808}"#).is_err(), "2^63");
        assert!(check(br#"{"a":-9223372036854775807}"#).is_ok());
        assert!(check(br#"{"a":01}"#).is_err(), "leading zero");
        assert!(check(b"\xEF\xBB\xBF{}").is_err(), "BOM");
        assert!(check("{\"a\":\"\\ud800\"}".as_bytes()).is_err(), "lone surrogate");
        assert!(check(br#"{} x"#).is_err(), "trailing");
        let deep = format!("{}{}", "[".repeat(33), "]".repeat(33));
        assert!(check(deep.as_bytes()).is_err());
        let ok = format!("{}{}", "[".repeat(32), "]".repeat(32));
        assert!(check(ok.as_bytes()).is_ok());
    }
}
