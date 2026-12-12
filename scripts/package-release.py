#!/usr/bin/env python3
"""Build deterministic, bounded release archives and an optional signed manifest."""
import argparse
import gzip
import hashlib
import json
import os
import pathlib
import re
import struct
import subprocess
import tarfile

REPO = pathlib.Path(__file__).resolve().parents[1]
DATABASE_SCHEMA = int(re.search(r"^pub const DATABASE_SCHEMA: u32 = ([0-9]+);$", (REPO / "src/db.rs").read_text(), re.MULTILINE)[1])
TARGETS = {"x86_64-unknown-linux-musl": 62, "aarch64-unknown-linux-musl": 183}


def digest(path):
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            value.update(chunk)
    return value.hexdigest()


def static_elf(path, machine):
    with path.open("rb") as stream:
        header = stream.read(64)
        if header[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", header, 18)[0] != machine:
            raise SystemExit("Release binary has an unexpected ELF architecture")
        offset = struct.unpack_from("<Q", header, 32)[0]
        size, count = struct.unpack_from("<HH", header, 54)
        if size < 4 or count > 1024:
            raise SystemExit("Invalid ELF program headers")
        for index in range(count):
            stream.seek(offset + index * size)
            if struct.unpack("<I", stream.read(4))[0] == 3:
                raise SystemExit("Official Linux release binaries must be static (no ELF interpreter)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--asset", action="append", required=True, metavar="TARGET=/path/to/solidmailer")
    parser.add_argument("--output", type=pathlib.Path, required=True)
    parser.add_argument("--signing-key", type=pathlib.Path)
    args = parser.parse_args()
    if not re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", args.version):
        parser.error("a stable semantic version is required")
    os.umask(0o077)
    args.output.mkdir(parents=True, exist_ok=True)
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    assets = []
    seen = set()
    for specification in args.asset:
        target, separator, source = specification.partition("=")
        if not separator or target not in TARGETS or target in seen:
            parser.error("each supported target must have exactly one binary")
        seen.add(target)
        binary = pathlib.Path(source).resolve(strict=True)
        if not 0 < binary.stat().st_size <= 256 * 1024**2:
            raise SystemExit("Release binary exceeds the permitted size")
        static_elf(binary, TARGETS[target])
        filename = f"solidmailer-v{args.version}-{target}.tar.gz"
        archive = args.output / filename
        files = [("solidmailer", binary, 0o755), ("LICENSE", REPO / "LICENSE", 0o644), ("THIRD-PARTY-NOTICES.txt", REPO / "THIRD-PARTY-NOTICES.txt", 0o644), ("release-public-key.pem", REPO / "assets/release-public-key.pem", 0o644)]
        if (REPO / "README.md").is_file():
            files.append(("README.md", REPO / "README.md", 0o644))
        with archive.open("xb") as output:
            with gzip.GzipFile(filename="", fileobj=output, mode="wb", mtime=epoch, compresslevel=6) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
                    for name, path, mode in files:
                        info = tarfile.TarInfo(name)
                        info.size = path.stat().st_size
                        info.mode = mode
                        info.mtime = epoch
                        info.uid = info.gid = 0
                        with path.open("rb") as data:
                            tar.addfile(info, data)
            output.flush()
            os.fsync(output.fileno())
        if archive.stat().st_size > 160 * 1024**2:
            raise SystemExit("Compressed release exceeds the updater's maximum size")
        assets.append({"target": target, "name": filename, "size": archive.stat().st_size, "sha256": digest(archive), "binary_sha256": digest(binary)})
    manifest = args.output / "manifest.json"
    with manifest.open("xb") as output:
        output.write((json.dumps({"format": 1, "repository": "solidmailer/solidmailer", "version": args.version, "database_schema": DATABASE_SCHEMA, "assets": sorted(assets, key=lambda a: a["target"])}, indent=2, sort_keys=True) + "\n").encode())
        output.flush()
        os.fsync(output.fileno())
    if args.signing_key:
        signature = args.output / "manifest.json.sig"
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", str(args.signing_key), "-rawin", "-in", str(manifest), "-out", str(signature)], check=True)
        subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(REPO / "assets/release-public-key.pem"), "-rawin", "-in", str(manifest), "-sigfile", str(signature)], check=True, stdout=subprocess.DEVNULL)
    for name in ("install.sh", "release-public-key.pem"):
        source = REPO / ("install.sh" if name == "install.sh" else "assets/release-public-key.pem")
        with (args.output / name).open("xb") as output:
            output.write(source.read_bytes())
    files = sorted(path for path in args.output.iterdir() if path.is_file() and path.name != "SHA256SUMS")
    with (args.output / "SHA256SUMS").open("x") as output:
        output.write("".join(f"{digest(path)}  {path.name}\n" for path in files))
    print(f"Packaged {len(assets)} target(s) for v{args.version}; signature {'verified' if args.signing_key else 'pending'}")


if __name__ == "__main__":
    main()
