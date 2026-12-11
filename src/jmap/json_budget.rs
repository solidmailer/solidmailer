//! Preflight JSON shape before serde allocates a Value tree. Count conservative
//! node/map overhead without allocating or attempting to replace JSON validation.
pub fn estimate(bytes: &[u8], limit: usize) -> Option<usize> {
    let mut size = bytes.len();
    let mut string = false;
    let mut escape = false;
    let mut atom = false;
    let mut depth = 0usize;
    for byte in bytes {
        if string {
            if escape {
                escape = false;
            } else if *byte == b'\\' {
                escape = true;
            } else if *byte == b'"' {
                string = false;
            }
            continue;
        }
        let charge = match byte {
            b'"' => {
                string = true;
                atom = false;
                128
            }
            b'{' | b'[' => {
                depth = depth.checked_add(1)?;
                if depth > 128 {
                    return None;
                }
                atom = false;
                128
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                atom = false;
                0
            }
            b',' | b':' => {
                atom = false;
                0
            }
            byte if byte.is_ascii_whitespace() => {
                atom = false;
                0
            }
            _ if !atom => {
                atom = true;
                64
            }
            _ => 0,
        };
        size = size.checked_add(charge)?;
        if size > limit {
            return None;
        }
    }
    Some(size.max(1024))
}

pub fn value(value: &serde_json::Value, limit: usize) -> Option<usize> {
    fn walk(value: &serde_json::Value, left: &mut usize, depth: usize) -> Option<()> {
        if depth > 128 {
            return None;
        }
        let own = 64 + value.as_str().map_or(0, str::len);
        *left = left.checked_sub(own)?;
        match value {
            serde_json::Value::Array(values) => {
                for value in values {
                    walk(value, left, depth + 1)?;
                }
            }
            serde_json::Value::Object(map) => {
                for (key, value) in map {
                    *left = left.checked_sub(128 + key.len())?;
                    walk(value, left, depth + 1)?;
                }
            }
            _ => {}
        }
        Some(())
    }
    let mut left = limit;
    walk(value, &mut left, 0)?;
    Some(limit - left)
}
