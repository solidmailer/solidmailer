"""Independent MS-OXCMAPIHTTP address-book encoders and decoders over TLS."""
import struct
import uuid


def run(client, fixture, server_guid):
    class Reader:
        def __init__(self, value):
            self.value, self.offset = value, 0

        def take(self, count):
            assert 0 <= count <= len(self.value) - self.offset
            data = self.value[self.offset:self.offset + count]
            self.offset += count
            return data

        def number(self, size=4):
            return int.from_bytes(self.take(size), "little")

        def present(self):
            return self.number(1) != 0

        def tags(self):
            return [self.number() for _ in range(self.number())]

        def property(self, kind):
            if kind in (0x1e, 0x1f, 0x102) or kind & 0x1000:
                assert self.number(1) == 0xff, "address-book values require their own presence byte"
            if kind in (3, 0xa):
                return self.number()
            if kind == 0xb:
                return self.present()
            if kind == 0x102:
                return self.take(self.number())  # NSPI uses 32-bit binary lengths.
            if kind in (0x1e, 0x1f):
                size = 1 if kind == 0x1e else 2
                data = bytearray()
                while True:
                    unit = self.take(size)
                    if unit == b"\0" * size:
                        break
                    data.extend(unit)
                return data.decode("cp1252" if kind == 0x1e else "utf-16le")
            if kind in (0x101e, 0x101f):
                return [self.property(kind & ~0x1000) for _ in range(self.number())]
            raise AssertionError(f"unsupported independent decoder type: {kind:x}")

        def tagged(self):
            values = {}
            for _ in range(self.number()):
                tag = self.number()
                values[tag] = self.property(tag & 0xffff)
            return values

        def row(self, tags):
            flagged = self.number(1)
            assert flagged in (0, 1)
            values = []
            for tag in tags:
                kind = tag & 0xffff
                if not kind:
                    kind = self.number(2)
                flag = self.number(1) if flagged else 0
                values.append({"error": self.number()} if flag == 0xa else None if flag == 1 else self.property(kind))
            return values

        def finish(self):
            assert self.number() == 0
            assert self.offset == len(self.value), (self.offset, len(self.value))

    def call(kind, body, error=0):
        code, result = client.call(kind, body + b"\0" * 4)
        assert code == 0, (kind, code)
        reader = Reader(result)
        assert reader.number() == 0
        assert reader.number() == error, (kind, result[:16])
        return reader

    def state(values=None):
        return bytes([0xff]) + struct.pack("<9I", *(values or [0, 0, 0, 0, 0, 0, 1252, 1033, 1033]))

    def tags(values):
        return b"\xff" + struct.pack("<I", len(values)) + b"".join(struct.pack("<I", tag) for tag in values)

    def names(values, wide=True):
        return b"\xff" + struct.pack("<I", len(values)) + b"".join((name + "\0").encode("utf-16le" if wide else "ascii") for name in values)

    reader = call("GetSpecialTable", struct.pack("<I", 4) + state() + b"\xff" + b"\0" * 4)
    assert reader.number() == 1252 and reader.present() and reader.number() == 1
    assert reader.present() and reader.number() == 1
    gal = reader.tagged()
    reader.finish()
    assert list(gal) == [0x0fff0102, 0x36000003, 0x30050003, 0xfffd0003, 0x3001001f, 0xfffb000b]
    assert gal[0xfffd0003] == 0 and gal[0x3001001f] == "Global Address List" and gal[0xfffb000b] is False
    assert gal[0x0fff0102][24:28] == struct.pack("<I", 0x100) and gal[0x0fff0102][28:] == b"/\0"
    unicode_hierarchy = [71, 72, 73, 74, 75, 76, 1200, 1041, 1041]
    reader = call("GetSpecialTable", struct.pack("<I", 4) + state(unicode_hierarchy) + b"\0")
    assert reader.number() == 1200 and reader.present() and reader.number() == 1
    assert reader.present() and reader.number() == 1 and reader.tagged() == gal
    reader.finish()
    for flags, version in [(4, 1)]:
        reader = call("GetSpecialTable", struct.pack("<I", flags) + state() + b"\xff" + struct.pack("<I", version))
        assert reader.number() == 1252 and reader.present() and reader.number() == 1
        assert reader.present() and reader.number() == 0
        reader.finish()

    # Address creation is a separate table: its version is not a cache key,
    # strings stay ANSI even if the hierarchy Unicode bit is also supplied.
    creation = None
    for flags, version in [(2, 0), (2, 1), (6, 1), (0xfffffffe, 37)]:
        reader = call("GetSpecialTable", struct.pack("<I", flags) + state() + b"\xff" + struct.pack("<I", version))
        assert reader.number() == 1252 and reader.present() and reader.number() == 1
        assert reader.present() and reader.number() == 1
        current = reader.tagged()
        reader.finish()
        assert current[0x3002001e] == "SMTP" and current[0x39000003] == 0
        assert current[0x3001001e] and current[0x30050003] == 0 and current[0x3609000b] is True
        assert current[0x0ff60102] == struct.pack("<I", 16)
        entry = current[0x0fff0102]
        assert entry[:28] == b"\0" * 4 + bytes.fromhex("dca740c8c042101ab4b908002b2fe182") + struct.pack("<II", 1, 0x102)
        assert creation is None or creation == current
        creation = current
    unknown_locale = [71, 72, 73, 74, 75, 76, 1252, 1041, 1041]
    reader = call("GetSpecialTable", struct.pack("<I", 2) + state(unknown_locale) + b"\0")
    assert reader.number() == 1252 and reader.present() and reader.number() == 1
    assert reader.present() and reader.number() == 0
    reader.finish()
    template_dn = creation[0x0fff0102][28:-1].decode("ascii")

    def template(display=0, dn=None, flags=5, cp=1252, locale=1033, error=0):
        optional_dn = b"\0" if dn is None else b"\xff" + dn.encode("ascii") + b"\0"
        reader = call("GetTemplateInfo", struct.pack("<II", flags, display) + optional_dn + struct.pack("<II", cp, locale), error)
        assert reader.number() == (1252 if cp == 0 else cp)
        assert reader.present() == (error == 0)
        values = reader.tagged() if error == 0 else None
        reader.finish()
        return values

    def controls(blob):
        reader = Reader(blob)
        assert reader.number() == 1
        count = reader.number()
        assert 1 <= count <= 32
        rows = [struct.unpack("<9I", reader.take(36)) for _ in range(count)]
        decoded = []
        for x, width, y, height, kind, flags, prop, size, offset in rows:
            assert width and height and x + width <= 400 and y + height <= 110
            assert reader.offset <= offset < len(blob)
            end = blob.index(b"\0", offset)
            caption = blob[offset:end].decode("cp1252")
            assert kind in (0, 1, 8)
            if kind in (0, 8):
                assert prop == 0 and size == 0 and caption
            else:
                assert 0 < size <= 255 and caption == "*" and prop & 0xffff in (0x1e, 0x1f)
            decoded.append((kind, flags, prop, caption))
        assert decoded[0][0] == 8
        return decoded

    def format_address(script, properties):
        # Execute the published formatting instructions independently, using
        # edited dialog values to produce an actual SMTP recipient address.
        words = struct.unpack("<" + "I" * (len(script) // 4), script)
        assert words[0] == len(words) - 1
        result, offset = "", 1
        for _ in range(32):
            opcode = words[offset]
            offset += 1
            if opcode == 0:
                assert offset == len(words)
                return result
            assert opcode == 2
            result += properties[words[offset]]
            offset += 1
        raise AssertionError("address formatting did not halt")

    smtp = template(dn=template_dn, flags=0x65)
    assert set(smtp) == {0x00010102, 0x00040102}
    smtp_controls = controls(smtp[0x00010102])
    inputs = [row for row in smtp_controls if row[0] == 1]
    assert [row[2] for row in inputs] == [0x3001001f, 0x3003001e]
    assert all(row[1] & 6 == 6 for row in inputs), "creation fields must be editable and required"
    assert format_address(smtp[0x00040102], {0x3003001e: "external.person@remote.invalid"}) == "external.person@remote.invalid"
    assert template(display=0xffffffff, dn=template_dn.upper(), locale=0xffffffff) == smtp
    assert template(display=0x102, locale=0, cp=0) == smtp
    assert template(dn=template_dn, cp=65001) == smtp
    assert template(dn=template_dn, flags=0x10) == {0x3002001e: "SMTP"}
    assert template(dn=template_dn, flags=0x80000000) == {}
    assert set(template(dn=template_dn, flags=1)) == {0x00010102}
    assert set(template(dn=template_dn, flags=4)) == {0x00040102}
    details = template()
    assert template(display=6) == details
    details_controls = controls(details[0x00010102])
    assert [row[2] for row in details_controls if row[0] == 1] == [0x3001001f, 0x39fe001f]
    assert all(row[1] & 2 == 0 for row in details_controls), "directory details must remain read only"
    search = template(display=0x200)
    search_controls = controls(search[0x00010102])
    assert [row[2] for row in search_controls if row[0] == 1] == [0x360c001f, 0x39fe001f]
    assert all(row[1] & 2 for row in search_controls if row[0] == 1)
    assert format_address(search[0x00040102], {}) == ""
    template(cp=1200, error=0x8004011e)
    template(cp=9999, error=0x8004011e)
    template(locale=1041, error=0x8004011f)
    template(display=1, error=0x8004011f)
    template(dn="/o=unknown/cn=template", error=0x8004011f)
    template(dn="", error=0x8004011f)
    assert client.call("PING")[0] == 0, "semantic template errors must not destroy the directory context"

    columns = [0xfffd0003, 0x3001001f, 0x39fe001f, 0x0fff0102, 0x300b0102]
    position = None
    people = []
    for _ in range(3):
        reader = call("QueryRows", b"\0" * 4 + state(position) + struct.pack("<II", 0, 1) + tags(columns))
        assert reader.present()
        position = [reader.number() for _ in range(9)]
        assert position[5] == 2 and position[3] == 0
        assert reader.present() and reader.tags() == columns
        count = reader.number()
        people += [reader.row(columns) for _ in range(count)]
        reader.finish()
    assert len(people) == 2 and position[2] == 2 and position[4] == 2
    alice, admin = people
    assert admin[:3] == [admin[0], "Administrator", fixture["email"]]
    assert alice[:3] == [alice[0], "Áaron 📨", "alice@example.test"], "NSPI did not use linguistic English sorting"
    assert min(admin[0], alice[0]) >= 256 and admin[0] != alice[0]
    for person in people:
        entry = person[3]
        assert entry[:4] == b"\0" * 4 and entry[4:20] == bytes.fromhex("dca740c8c042101ab4b908002b2fe182")
        assert entry[20:28] == struct.pack("<II", 1, 0)
        assert person[4] == b"EX:" + entry[28:-1].upper() + b"\0"

    owner_dn = admin[3][28:-1].decode("ascii")
    reader = call("DNToMId", b"\0" * 4 + names([owner_dn, alice[3][28:-1].decode("ascii"), "/o=missing"], wide=False))
    assert reader.present() and reader.tags() == [admin[0], alice[0], 0]
    reader.finish()

    target_state = [0, 0, admin[0], 0, 0, 0, 1252, 1033, 1033]
    requested = [0x39fe0000, 0x800f101f, 0x66660003]
    reader = call("GetProps", b"\0" * 4 + state(target_state) + tags(requested), error=0x40380)
    assert reader.number() == 1252 and reader.present()
    values = reader.tagged()
    reader.finish()
    assert values[0x39fe001f] == fixture["email"] and values[0x6666000a] == 0x8004010f
    assert values[0x800f101f][0] == "SMTP:" + fixture["email"]
    assert "smtp:native-alias@example.test" in values[0x800f101f]
    reader = call("GetProps", b"\0" * 4 + state(target_state) + b"\0")
    assert reader.number() == 1252 and reader.present()
    all_values = reader.tagged()
    reader.finish()
    assert all_values[0x39fe001e] == fixture["email"] and 0x800f101e in all_values
    assert all_values[0x0ff60102] == struct.pack("<I", admin[0]), "NSPI instance keys must be four-byte little-endian MIDs"
    assert all_values[0x0ff90102] == all_values[0x39020102] == admin[3]
    assert all_values[0x3f080003] == 0
    assert format_address(details[0x00040102], all_values) == owner_dn

    # The details dialog's controls retrieve real Unicode directory values.
    detail_columns = [row[2] for row in details_controls if row[0] == 1]
    detail_state = list(target_state)
    detail_state[2] = alice[0]
    reader = call("GetProps", b"\0" * 4 + state(detail_state) + tags(detail_columns))
    assert reader.number() == 1252 and reader.present()
    assert reader.tagged() == {0x3001001f: "Áaron 📨", 0x39fe001f: "alice@example.test"}
    reader.finish()

    reader = call("GetProps", struct.pack("<I", 2) + state(target_state) + tags([0x0fff0102]))
    assert reader.number() == 1252 and reader.present()
    ephemeral = reader.tagged()[0x0fff0102]
    reader.finish()

    # A hostile declared array count cannot allocate memory or leave the
    # context usable after malformed framing. A new bind recovers cleanly.
    code, _ = client.call("QueryRows", b"\0" * 4 + state() + struct.pack("<I", 0xffffffff) + b"\0" * 4)
    assert code == 12
    assert client.call("PING")[0] != 0
    code, bound = client.call("Bind", struct.pack("<IBI", 0, 0, 0))
    assert code == 0 and uuid.UUID(bytes_le=bound[8:24]) == server_guid
    assert ephemeral == b"\x87\0\0\0" + server_guid.bytes_le + struct.pack("<III", 1, 0, admin[0])

    explicit = list(target_state)
    explicit[2] = 0xffffffff  # Explicit tables ignore the implicit table position.
    explicit[1] = 0x12345678  # And the implicit container, including GetMatches' bookmark.
    reader = call("QueryRows", b"\0" * 4 + state(explicit) + struct.pack("<III", 1, alice[0], 128) + tags(columns))
    assert reader.present() and [reader.number() for _ in range(9)] == explicit
    assert reader.present() and reader.tags() == columns and reader.number() == 1
    assert reader.row(columns) == alice
    reader.finish()

    lookup_columns = [0xfffd0003, 0x39fe001f, 0x3001001f]
    reader = call("ResolveNames", b"\0" * 4 + state() + tags(lookup_columns) + names(["Alice", "missing person", "=SMTP: native-alias@example.test", "A", "lookup%literal"]))
    assert reader.number() == 1252 and reader.present()
    assert reader.tags() == [2, 0, 2, 1, 0]
    assert reader.present() and reader.tags() == lookup_columns and reader.number() == 2
    assert reader.row(lookup_columns) == [alice[0], "alice@example.test", "Áaron 📨"]
    assert reader.row(lookup_columns) == [admin[0], fixture["email"], "Administrator"]
    reader.finish()
    reader = call("ResolveNames", b"\0" * 4 + state() + tags(lookup_columns) + names(["native-alias", "abuse", "native-%"]))
    assert reader.number() == 1252 and reader.present() and reader.tags() == [2, 2, 0]
    assert reader.present() and reader.tags() == lookup_columns and reader.number() == 2
    assert reader.row(lookup_columns) == [admin[0], fixture["email"], "Administrator"]
    assert reader.row(lookup_columns) == [admin[0], fixture["email"], "Administrator"]
    reader.finish()

    reader = call("GetPropList", struct.pack("<III", 0, admin[0], 1200))
    assert reader.present() and 0x39fe001f in reader.tags()
    reader.finish()
    reader = call("QueryColumns", struct.pack("<II", 0, 0x80000000))
    assert reader.present() and 0x800f101f in reader.tags()
    reader.finish()

    moved = [0, 0, alice[0], 1, 0, 2, 1252, 1033, 1033]
    reader = call("UpdateStat", b"\0" * 4 + state(moved) + b"\xff")
    assert reader.present()
    moved = [reader.number() for _ in range(9)]
    assert moved[2:6] == [admin[0], 0, 1, 2]
    assert reader.present() and reader.number() == 1
    reader.finish()
    absolute = [0, 0, admin[0], 0, 0, 2, 1252, 1033, 1033]
    reader = call("UpdateStat", b"\0" * 4 + state(absolute) + b"\xff")
    assert reader.present()
    positioned = [reader.number() for _ in range(9)]
    assert positioned[2:6] == [admin[0], 0, 1, 2]
    assert reader.present() and reader.number() == 0, "stale NumPos overrode absolute positioning"
    reader.finish()

    reader = call("GetProps", b"\0" * 4 + state([0, 0, 0xffffffff, 0, 0, 0, 1252, 1033, 1033]) + tags([0x39fe001f]), error=0x8004010f)
    assert reader.number() == 1252 and not reader.present()
    reader.finish()

    # Position comparisons and seeks must share the directory's linguistic
    # ordering, including accented Unicode, rather than compare UTF-8 bytes.
    for first, second, result in [(alice[0], admin[0], -1), (admin[0], alice[0], 1), (admin[0], admin[0], 0)]:
        reader = call("CompareMIds", b"\0" * 4 + state() + struct.pack("<II", first, second))
        assert int.from_bytes(reader.take(4), "little", signed=True) == result
        reader.finish()
    reader = call("CompareMIds", b"\0" * 4 + state() + struct.pack("<II", admin[0], 0xffffffff), error=0x80004005)
    assert reader.number() == 0
    reader.finish()

    def seek_request(text, requested=columns, explicit=None, current=None, tag=0x3001001f, raw=None):
        value = (text + "\0").encode("utf-16le") if raw is None else raw
        target = b"\xff" + struct.pack("<I", tag) + (b"\xff" if tag & 0xffff in (0x1e, 0x1f) else b"") + value
        table = b"\0" if explicit is None else tags(explicit)
        return b"\0" * 4 + state(current) + target + table + (b"\0" if requested is None else tags(requested))

    def seek_response(body, current=None, error=0, expected=None, row_ids=None, requested=columns):
        reader = call("SeekEntries", body, error=error)
        assert reader.present()
        updated = [reader.number() for _ in range(9)]
        assert updated == (expected if expected is not None else current)
        if row_ids is None:
            assert not reader.present()
        else:
            assert reader.present() and reader.tags() == requested and reader.number() == len(row_ids)
            for mid in row_ids:
                values = reader.row(requested)
                assert values[0] == mid
                if 0x0fff0102 in requested:
                    entry = values[requested.index(0x0fff0102)]
                    assert entry == b"\x87\0\0\0" + server_guid.bytes_le + struct.pack("<III", 1, 0, mid)
        reader.finish()

    initial = [0, 0, 0xffffffff, 7, 99, 999, 1252, 1033, 1033]
    sought = list(initial)
    sought[2], sought[4], sought[5] = admin[0], 1, 2
    seek_response(seek_request("ad", current=initial), expected=sought, row_ids=[admin[0]])
    seek_response(seek_request("Ad", current=initial, requested=None), expected=sought)
    seek_response(seek_request("zzzzzz", current=initial), current=initial, error=0x8004010f)
    seek_response(seek_request("Ad", current=initial, explicit=[]), current=initial, error=0x8004010f)
    seek_response(seek_request("Ad", current=initial, explicit=[admin[0], alice[0]]), current=initial, error=0x80004005)
    seek_response(seek_request("Ad", current=initial, explicit=[0xffffffff]), current=initial, error=0x80004005)
    seek_response(seek_request("Ad", current=initial, tag=0x39fe001f), current=initial, error=0x80004005)
    seek_response(seek_request("", current=initial, tag=0x30010003, raw=struct.pack("<I", 1)), current=initial, error=0x80004005)
    seek_response(b"\0" * 4 + state(initial) + b"\0\0\0", current=initial, error=0x80004005)
    seek_response(b"\0" * 4 + state(initial) + b"\xff" + struct.pack("<I", 0x3001001f) + b"\0\0\0", current=initial, error=0x80004005)
    sought[2], sought[4], sought[5] = admin[0], 0, 1
    seek_response(seek_request("Ad", current=initial, explicit=[admin[0]]), expected=sought, row_ids=[admin[0]])
    sought[2], sought[4], sought[5] = admin[0], 1, 2
    seek_response(seek_request("Ad", current=initial, explicit=[alice[0], admin[0]]), expected=sought, row_ids=[admin[0]])
    sought[2], sought[4], sought[5] = alice[0], 0, 2
    for tag, raw in [(0x3001001f, None), (0x3001001e, b"\xc1\0")]:
        seek_response(seek_request("Á", current=initial, tag=tag, raw=raw), expected=sought, row_ids=[alice[0], admin[0]])
    utf8 = list(initial)
    utf8[6] = 65001
    utf8_result = list(sought)
    utf8_result[6] = 65001
    seek_response(seek_request("", current=utf8, tag=0x3001001e, raw="Á\0".encode("utf-8")), expected=utf8_result, row_ids=[alice[0], admin[0]])
    for field, value, error in [(0, 1, 0x80004005), (1, 500, 0x80040405), (6, 1200, 0x8004011e), (8, 1043, 0x8004011f)]:
        invalid = list(initial)
        invalid[field] = value
        seek_response(seek_request("Ad", current=invalid), current=invalid, error=error)
    # Explicit-table rows are all-or-error; no successful truncated table.
    seek_response(seek_request("", current=initial, explicit=[admin[0]] * 129), current=initial, error=0x80040403)
    sought[2], sought[4], sought[5] = admin[0], 0, 129
    seek_response(seek_request("", current=initial, explicit=[admin[0]] * 129, requested=None), expected=sought)

    for selected, explicit, expected_ids in [(admin[0], [admin[0], 0xffffffff, alice[0]], [alice[0], admin[0]]), (0xffffffff, [admin[0], alice[0]], [alice[0], admin[0]]), (admin[0], [], [])]:
        current = list(initial)
        current[2] = selected
        reader = call("ResortRestriction", b"\0" * 4 + state(current) + tags(explicit))
        expected = list(current)
        expected[5] = len(expected_ids)
        if selected not in expected_ids:
            expected[2], expected[4] = 0, 0
        assert reader.present() and [reader.number() for _ in range(9)] == expected
        assert reader.present() and reader.tags() == expected_ids
        reader.finish()
    reader = call("ResortRestriction", b"\0" * 4 + state(initial) + b"\0", error=0x80070057)
    assert reader.present() and [reader.number() for _ in range(9)] == initial and not reader.present()
    reader.finish()

    huge_table = seek_request("Ad", current=initial, requested=None)[:-2] + b"\xff" + struct.pack("<I", 0xffffffff)
    assert client.call("SeekEntries", huge_table + b"\0" * 4)[0] == 12
    assert client.call("PING")[0] != 0
    code, bound = client.call("Bind", struct.pack("<IBI", 0, 0, 0))
    assert code == 0 and uuid.UUID(bytes_le=bound[8:24]) == server_guid


    # GetMatches uses ordinary tagged values (no address-book presence byte)
    # and 32-bit restriction counts, independently encoded here.
    def scalar(tag, value):
        kind = tag & 0xffff
        if kind == 0x1f:
            return (value + "\0").encode("utf-16le")
        if kind == 0x1e:
            return (value + "\0").encode("cp1252")
        if kind == 0x102:
            return struct.pack("<I", len(value)) + value
        if kind == 0xb:
            return bytes([int(value)])
        return struct.pack("<I", value & 0xffffffff)

    def prop(tag, value, op=4, given=None):
        given = tag & ~0x1000 if given is None else given
        return b"\x04" + bytes([op]) + struct.pack("<II", tag, given) + scalar(given, value)

    def content(tag, value, flags=0x10002):
        return b"\x03" + struct.pack("<III", flags, tag, tag & ~0x1000) + scalar(tag & ~0x1000, value)

    def combine(kind, *children):
        return bytes([kind]) + struct.pack("<I", len(children)) + b"".join(children)

    def match_request(restriction, current, requested, count, named=None):
        name = b"\0" if named is None else b"\xff" + named[0].bytes_le + struct.pack("<I", named[1])
        # Reserved MID list and interface flags must not change Filter's scope.
        return (b"\0" * 4 + state(current) + tags([0xffffffff]) + struct.pack("<I", 0xffffffff)
                + (b"\0" if restriction is None else b"\xff" + restriction) + name + struct.pack("<I", count)
                + (b"\0" if requested is None else tags(requested)))

    match_state = [0, 0, admin[0], 7, 99, 999, 1252, 1033, 1033]
    def matches(restriction, expected_ids, requested=columns, count=128, error=0, current=None, named=None):
        current = match_state if current is None else current
        reader = call("GetMatches", match_request(restriction, current, requested, count, named), error=error)
        assert reader.present()
        updated = [reader.number() for _ in range(9)]
        expected = list(current)
        if not error:
            expected[1] = current[2]
        assert updated == expected, (updated, expected)
        if error:
            assert not reader.present() and not reader.present()
        else:
            assert reader.present() and reader.tags() == expected_ids
            if requested is None:
                assert not reader.present()
            else:
                assert reader.present() and reader.tags() == requested and reader.number() == len(expected_ids)
                for mid in expected_ids:
                    values = reader.row(requested)
                    assert values[0] == mid
                    if 0x0fff0102 in requested:
                        entry = values[requested.index(0x0fff0102)]
                        assert entry == b"\x87\0\0\0" + server_guid.bytes_le + struct.pack("<III", 1, 0, mid)
        reader.finish()

    for value, expected_ids in [("Alice", [alice[0]]), ("A", [alice[0], admin[0]]), ("aaron", [alice[0]]),
                                ("native-alias", [admin[0]]), ("=SMTP: native-alias@example.test", [admin[0]]),
                                ("native-%", []), ("' OR TRUE --", []), (owner_dn, [admin[0]]), ("", [])]:
        matches(prop(0x360c001f, value), expected_ids)
    matches(prop(0x360c001e, "Alice"), [alice[0]])
    utf8_state = list(match_state)
    utf8_state[6] = 65001
    utf8_filter = b"\x04\x04" + struct.pack("<II", 0x3001001e, 0x3001001e) + "Áaron 📨\0".encode("utf-8")
    matches(utf8_filter, [alice[0]], current=utf8_state)
    matches(prop(0x360c001f, "Alice", op=5), [admin[0]])
    matches(content(0x3001001f, "ad"), [admin[0]])
    matches(content(0x3001001f, "ad", flags=2), [])
    matches(content(0x3001001f, "Áa", flags=2), [alice[0]])
    matches(content(0x3001001f, "Aa", flags=0x20002), [alice[0]])
    matches(content(0x3001001f, "aa", flags=0x20002), [])  # Ignore accents preserves case.
    matches(content(0x3001001f, "aa", flags=0x40002), [alice[0]])
    matches(content(0x3001001f, "áaron 📨", flags=0x10000), [alice[0]])
    matches(content(0x3001001f, "a\u0301aron 📨", flags=0x10000), [alice[0]])
    matches(content(0x3001001e, "Áa", flags=2), [alice[0]])
    matches(content(0x3001001f, "strat", flags=0x10001), [admin[0]])
    matches(content(0x3001001f, "%_", flags=0x10001), [])
    matches(prop(0x0ff60102, struct.pack("<I", admin[0])), [admin[0]])
    matches(prop(0x300b0102, admin[4]), [admin[0]])
    matches(content(0x0ff90102, admin[3][-12:], flags=1), [admin[0]])
    matches(prop(0x800f101f, "smtp:native-alias@example.test"), [admin[0]])
    matches(prop(0x800f101f, "smtp:native-alias@example.test", op=5), [alice[0]])
    matches(content(0x800f101f, "SMTP:NATIVE-ALIAS", flags=0x10002), [admin[0]])
    matches(prop(0xfffd0003, admin[0]), [admin[0]])
    matches(prop(0x3f080003, 0), [alice[0], admin[0]])
    matches(prop(0x39000003, -1, op=2), [alice[0], admin[0]])
    matches(prop(0x3a40000b, False), [alice[0], admin[0]])
    exists = b"\x08" + struct.pack("<I", 0x3001001f)
    absent = b"\x08" + struct.pack("<I", 0x6666001f)
    matches(combine(0, exists, b"\x02" + prop(0x39fe001f, fixture["email"])), [alice[0]])
    matches(combine(1, prop(0x39fe001f, fixture["email"]), prop(0x39fe001f, "alice@example.test")), [alice[0], admin[0]])
    matches(combine(0, exists, absent), [])
    matches(combine(0), [alice[0], admin[0]], requested=None)
    matches(combine(1), [], count=0)
    matches(b"\x05\x04" + struct.pack("<II", 0x3001001f, 0x3a20001f), [alice[0], admin[0]])
    matches(b"\x06\x01" + struct.pack("<II", 0xfffd0003, 0xffffffff), [alice[0], admin[0]])
    matches(b"\x07\x04" + struct.pack("<II", 0x39000003, 4), [alice[0], admin[0]])
    comment = b"\x0a\x01" + struct.pack("<I", 0x6666001f) + "ignored\0".encode("utf-16le")
    matches(comment + b"\x01" + prop(0x39fe001f, fixture["email"]), [admin[0]])
    matches(comment + b"\0", [alice[0], admin[0]])
    matches(combine(0), None, count=1, error=0x80040403)
    matches(combine(0), None, count=0, error=0x80040403)
    matches(combine(1), [], count=0, requested=None)
    matches(prop(0x360c001f, "A"), [alice[0], admin[0]], requested=None, named=(uuid.uuid4(), 0x1234))
    matches(prop(0x360c001f, "A"), None, count=1, requested=None, error=0x80040403)
    matches(b"\x02" * 17 + exists, None, error=0x80040117)
    matches(b"\x0b" + struct.pack("<I", 1) + exists, None, error=0x80040117)
    matches(content(0x3001001f, "A", flags=0x80002), None, error=0x80040117)
    matches(prop(0x360c001f, "A", op=0x64), None, error=0x80040117)
    matches(prop(0x3a40000b, False, op=0), None, error=0x80040117)
    for field, value, error in [(1, 123, 0x80040405), (6, 1200, 0x8004011e), (8, 1043, 0x8004011f)]:
        invalid = list(match_state)
        invalid[field] = value
        matches(combine(1), None, current=invalid, error=error)
    matches(None, None, error=0x80040102)
    reference_state = list(match_state)
    reference_state[1] = 0x8009000d
    matches(None, None, current=reference_state, error=0x80040102, named=(uuid.uuid4(), 0x1234))
    reference_state[2] = 0xffffffff
    matches(None, None, current=reference_state, error=0x80004005)
    # Returned search bookmarks can be used with the explicit MID table.
    explicit = list(match_state)
    explicit[1] = explicit[2]
    reader = call("QueryRows", b"\0" * 4 + state(explicit) + struct.pack("<IIII", 2, alice[0], admin[0], 128) + tags(columns))
    assert reader.present() and [reader.number() for _ in range(9)] == explicit
    assert reader.present() and reader.tags() == columns and reader.number() == 2
    for mid in [alice[0], admin[0]]:
        assert reader.row(columns)[0] == mid
    reader.finish()
    # Hostile declarations are rejected before allocation and invalidate context.
    malformed_filter = b"\0" * 4 + state() + b"\0" + b"\0" * 4 + b"\xff\0" + struct.pack("<I", 0xffffffff)
    assert client.call("GetMatches", malformed_filter + b"\0" * 4)[0] == 12
    assert client.call("PING")[0] != 0
    code, bound = client.call("Bind", struct.pack("<IBI", 0, 0, 0))
    assert code == 0 and uuid.UUID(bytes_le=bound[8:24]) == server_guid

    assert client.call("GetTemplateInfo", struct.pack("<II", 5, 0) + b"\xff" + b"x" * 1025 + b"\0" + struct.pack("<III", 1252, 1033, 0))[0] == 12
    assert client.call("PING")[0] != 0
    code, bound = client.call("Bind", struct.pack("<IBI", 0, 0, 0))
    assert code == 0 and uuid.UUID(bytes_le=bound[8:24]) == server_guid

    # Rebinding reuses persistent IDs and the same server namespace.
    code, bound = client.call("Bind", struct.pack("<IBI", 0, 0, 0))
    assert code == 0 and uuid.UUID(bytes_le=bound[8:24]) == server_guid
    reader = call("DNToMId", b"\0" * 4 + names([owner_dn], wide=False))
    assert reader.present() and reader.tags() == [admin[0]]
    reader.finish()
    return {"owner_entry": admin[3], "owner_mid": admin[0], "alice_entry": alice[3]}
