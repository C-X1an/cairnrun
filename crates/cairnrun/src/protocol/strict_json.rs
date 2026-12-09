use crate::error::{CairnError, Result};
use serde::de::DeserializeOwned;
use std::collections::HashSet;

const MAX_JSON_DEPTH: usize = 32;

/// Strict JSON validator + deserializer:
/// - enforces valid UTF-8
/// - rejects duplicate object keys at EVERY nesting level (RFC 8259 strictness, AC-010)
/// - bounds nesting depth to prevent stack exhaustion
/// - rejects trailing bytes after root value
/// - relies on `#[serde(deny_unknown_fields)]` on target structs to reject unknown schema fields
pub fn from_strict_json_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| CairnError::invalid("invalid UTF-8 in JSON payload"))?;
    validate_no_duplicate_keys(text)?;
    serde_json::from_str(text)
        .map_err(|_| CairnError::invalid("JSON schema validation failed or unknown field"))
}

pub fn validate_no_duplicate_keys(input: &str) -> Result<()> {
    let mut parser = StrictScanner {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(CairnError::invalid("trailing data after JSON value"));
    }
    Ok(())
}

struct StrictScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictScanner<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<()> {
        if depth > MAX_JSON_DEPTH {
            return Err(CairnError::limit("JSON nesting depth exceeded"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => {
                let _ = self.parse_string()?;
                Ok(())
            }
            Some(b't') => self.expect_literal(b"true"),
            Some(b'f') => self.expect_literal(b"false"),
            Some(b'n') => self.expect_literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(CairnError::invalid("malformed JSON value")),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<()> {
        self.pos += 1; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(CairnError::invalid("expected string key in JSON object"));
            }
            let key = self.parse_string()?;
            if !keys.insert(key) {
                return Err(CairnError::invalid("duplicate JSON object key rejected"));
            }
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(CairnError::invalid("expected ':' after JSON object key"));
            }
            self.parse_value(depth)?;
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(()),
                _ => return Err(CairnError::invalid("expected ',' or '}' in JSON object")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<()> {
        self.pos += 1; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(()),
                _ => return Err(CairnError::invalid("expected ',' or ']' in JSON array")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        let start = self.pos;
        if self.next() != Some(b'"') {
            return Err(CairnError::invalid("expected opening quote"));
        }
        while let Some(b) = self.next() {
            match b {
                b'"' => {
                    let raw = std::str::from_utf8(&self.bytes[start..self.pos])
                        .map_err(|_| CairnError::invalid("invalid UTF-8 in JSON string"))?;
                    // Delegate exact JSON escape/surrogate decoding to serde_json so keys like
                    // "\u0061" and "a" canonicalize identically and are caught as duplicates.
                    return serde_json::from_str::<String>(raw)
                        .map_err(|_| CairnError::invalid("invalid JSON string escape"));
                }
                b'\\' => {
                    if self.next().is_none() {
                        return Err(CairnError::invalid("unterminated JSON string escape"));
                    }
                }
                0x00..=0x1F => {
                    return Err(CairnError::invalid(
                        "unescaped control character in JSON string",
                    ));
                }
                _ => {}
            }
        }
        Err(CairnError::invalid("unterminated JSON string"))
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(CairnError::invalid("invalid JSON literal"))
        }
    }

    fn parse_number(&mut self) -> Result<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.next() {
            Some(b'0') => {}
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(CairnError::invalid("invalid JSON number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.next(), Some(b'0'..=b'9')) {
                return Err(CairnError::invalid("invalid JSON fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.next(), Some(b'0'..=b'9')) {
                return Err(CairnError::invalid("invalid JSON exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}
