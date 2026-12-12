//! MS-OXCRPC 2.2.2.1 / 3.1.4.1.1: extended buffers, XOR and DIRECT2 LZ77.
use super::wire::{Reader, Writer, malformed};
use anyhow::{Result, ensure};
use std::borrow::Cow;

const MAX_BLOCKS: usize = 64;
pub(super) fn unpack(bytes: &[u8], maximum: usize) -> Result<Vec<Cow<'_, [u8]>>> {
    ensure!(
        bytes.len() <= maximum.saturating_add(MAX_BLOCKS * 8),
        malformed()
    );
    let mut input = Reader::new(bytes);
    let mut blocks = Vec::new();
    let mut used = 0usize;
    loop {
        ensure!(blocks.len() < MAX_BLOCKS && input.u16()? == 0, malformed());
        let flags = input.u16()?;
        ensure!(flags & !7 == 0, malformed());
        let size = input.u16()? as usize;
        let actual = input.u16()? as usize;
        ensure!(
            if flags & 1 == 0 {
                size == actual
            } else {
                size < actual
            },
            malformed()
        );
        used = used.checked_add(actual).ok_or_else(malformed)?;
        ensure!(used <= maximum, malformed());
        let data = input.take(size)?;
        let data = if flags & 2 != 0 {
            Cow::Owned(data.iter().map(|byte| byte ^ 0xa5).collect::<Vec<_>>())
        } else {
            Cow::Borrowed(data)
        };
        let data = if flags & 1 != 0 {
            Cow::Owned(decompress(&data, actual)?)
        } else {
            data
        };
        blocks.push(data);
        if flags & 4 != 0 {
            input.finish()?;
            return Ok(blocks);
        }
    }
}

/// Do not invent a short successful response when a ROP cannot fit: callers
/// must use the protocol's buffer-size failure instead of truncating payloads.
pub(super) fn pack(payload: &[u8], maximum: usize) -> Result<Vec<u8>> {
    let size: u16 = payload.len().try_into().map_err(|_| malformed())?;
    let mut out = Writer::new(maximum);
    out.u16(0)?;
    out.u16(4)?;
    out.u16(size)?;
    out.u16(size)?;
    out.raw(payload)?;
    Ok(out.finish())
}

fn decompress(bytes: &[u8], expected: usize) -> Result<Vec<u8>> {
    ensure!(expected <= u16::MAX as usize, malformed());
    let mut input = Reader::new(bytes);
    let mut output = Vec::with_capacity(expected);
    let mut remaining = 0u8;
    let mut mask = 0u32;
    let mut nibble = None;
    loop {
        if remaining == 0 {
            mask = input.u32()?;
            remaining = 32;
        }
        remaining -= 1;
        if mask & (1u32 << remaining) == 0 {
            ensure!(output.len() < expected, malformed());
            output.push(input.byte()?);
            continue;
        }
        // A metadata bit without following bytes is the required end marker.
        if input.remaining() == 0 {
            ensure!(output.len() == expected, malformed());
            return Ok(output);
        }
        let symbol = input.u16()?;
        let distance = (symbol >> 3) as usize + 1;
        let mut length = (symbol & 7) as usize;
        if length == 7 {
            length = if let Some(value) = nibble.take() {
                value
            } else {
                let byte = input.byte()?;
                nibble = Some((byte >> 4) as usize);
                (byte & 15) as usize
            };
            if length == 15 {
                length = input.byte()? as usize;
                if length == 255 {
                    length = input.u16()? as usize;
                    ensure!(length >= 277, malformed());
                } else {
                    length += 22;
                }
            } else {
                length += 7;
            }
        }
        length += 3;
        ensure!(
            distance <= output.len() && length <= expected - output.len(),
            malformed()
        );
        for _ in 0..length {
            output.push(output[output.len() - distance]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn published_direct2_pattern_overlap_and_shared_nibbles_decode() {
        // MS-OXCRPC 3.1.4.1.1.2.2's ABCABCDEF example and boundary encodings.
        assert_eq!(
            decompress(b"\0\0\0\x11ABC\x10\0DEF", 9).unwrap(),
            b"ABCABCDEF"
        );
        assert_eq!(
            decompress(b"\0\0\0\x60A\x07\0\x0fK", 101).unwrap(),
            vec![b'A'; 101]
        );
        let mut shared = vec![b'A'; 11];
        shared.extend_from_slice(&[b'B'; 12]);
        assert_eq!(
            decompress(b"\0\0\0\x58A\x07\0\x10B\x07\0", 23).unwrap(),
            shared
        );
        assert_eq!(
            decompress(b"\0\0\0\x60A\x07\0\x0f\xff\x15\x01", 281).unwrap(),
            vec![b'A'; 281]
        );
        assert!(decompress(b"\0\0\0\x60A\x07\0\x0fK", 100).is_err());
        assert!(decompress(b"\0\0\0\x80\xff\xff", 1024).is_err());
    }
    #[test]
    fn rpc_headers_bind_sizes_last_flag_and_output_budget() {
        let bytes = pack(b"payload", 15).unwrap();
        assert_eq!(unpack(&bytes, 7).unwrap()[0].as_ref(), b"payload");
        assert!(pack(b"payload", 14).is_err());
        assert!(unpack(&bytes, 6).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(unpack(&trailing, 20).is_err());
        let mut unknown = bytes.clone();
        unknown[2] |= 8;
        assert!(unpack(&unknown, 20).is_err());
        let mut no_last = bytes.clone();
        no_last[2] = 0;
        assert!(unpack(&no_last, 20).is_err());
        let encoded = b"\0\0\0\x60A\x07\0\x0fK";
        let mut frame = vec![0, 0, 7, 0, 9, 0, 101, 0];
        frame.extend(encoded.iter().map(|byte| byte ^ 0xa5));
        assert_eq!(unpack(&frame, 101).unwrap()[0].as_ref(), vec![b'A'; 101]);
    }
    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(2048))]
        #[test]
        fn malformed_and_structured_buffers_are_bounded(data in proptest::collection::vec(proptest::prelude::any::<u8>(),0..4096), expected in 0u16..=4096) {
            let _ = unpack(&data,8192);
            let _ = decompress(&data,expected as usize);
            let mut framed = vec![0,0,7,0];
            framed.extend((data.len() as u16).to_le_bytes()); framed.extend(expected.to_le_bytes()); framed.extend(&data);
            let _ = unpack(&framed,8192);
        }
    }
}
