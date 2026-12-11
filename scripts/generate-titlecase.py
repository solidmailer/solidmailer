#!/usr/bin/env python3
"""Regenerate the RFC 5051 simple-titlecase table from UnicodeData 18.0.0."""
import argparse
import hashlib
import pathlib

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("unicode_data", type=pathlib.Path)
args = parser.parse_args()
rows = []
for line in args.unicode_data.read_text().splitlines():
    fields = line.split(";")
    if len(fields) != 15:
        raise SystemExit("Invalid UnicodeData record")
    original = int(fields[0], 16)
    mapped = fields[14] or fields[12]
    if mapped:
        mapped = int(mapped, 16)
        if not 0 <= mapped <= 0x10FFFF:
            raise SystemExit("Invalid Unicode code point")
        if original != mapped:
            rows.append((original, mapped))
if rows != sorted(set(rows)) or not 1000 < len(rows) < 5000:
    raise SystemExit("Unexpected Unicode titlecase data")
root = pathlib.Path(__file__).resolve().parents[1]
with (root / "src/dav/titlecase.rs").open("w") as stream:
    stream.write("// SPDX-License-Identifier: Unicode-3.0\n// Generated from Unicode 18.0.0 UnicodeData.txt, fields 14/12.\n// Source: https://www.unicode.org/Public/18.0.0/ucd/UnicodeData.txt\n// SHA-256: " + hashlib.sha256(args.unicode_data.read_bytes()).hexdigest() + "\n// License: docs/licenses/UNICODE.txt. Regenerate with scripts/generate-titlecase.py.\n\npub const SIMPLE_TITLECASE: &[(u32,u32)] = &[\n")
    for original, mapped in rows:
        stream.write(f"    (0x{original:X}, 0x{mapped:X}),\n")
    stream.write("];\n")
print(f"Generated {len(rows)} simple titlecase mappings")
