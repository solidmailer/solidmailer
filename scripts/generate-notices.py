#!/usr/bin/env python3
"""Combine cargo-about 0.9.3 output with the pinned Rust/native runtime notices."""
import argparse
import html.parser
import json
import pathlib
import subprocess

REPO = pathlib.Path(__file__).resolve().parents[1]


class PlainText(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.output = []

    def handle_starttag(self, tag, attrs):
        if tag in ("p", "pre", "div", "li", "h1", "h2", "h3", "br"):
            self.output.append("\n")

    def handle_endtag(self, tag):
        if tag in ("p", "pre", "div", "li", "h1", "h2", "h3"):
            self.output.append("\n")

    def handle_data(self, data):
        self.output.append(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cargo_json", type=pathlib.Path)
    parser.add_argument("--rust-docs", type=pathlib.Path)
    parser.add_argument("--musl-notice", type=pathlib.Path, default=pathlib.Path("/usr/share/doc/musl/copyright"))
    parser.add_argument("--output", type=pathlib.Path, default=REPO / "THIRD-PARTY-NOTICES.txt")
    args = parser.parse_args()
    report = json.loads(args.cargo_json.read_text())
    version = subprocess.check_output(["rustc", "--version"], text=True).strip()
    if not version.startswith("rustc 1.100.1 "):
        parser.error("notices must use the pinned Rust 1.100.1 toolchain")
    if args.rust_docs is None:
        sysroot = subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip()
        args.rust_docs = pathlib.Path(sysroot) / "share/doc/rust"
    output = [
        "solidMailer — third-party notices\n",
        "solidMailer is licensed under AGPL-3.0-or-later; see LICENSE.\n"
        "Dependency and runtime components retain their own licenses below.\n"
        "The dependency list covers both official Linux musl targets and their\n"
        "build dependencies. Upstream Rust notices also cover other targets.\n"
        "Generated with cargo-about 0.9.3 and the pinned Cargo.lock.\n",
        "\nmail-parser 1.0.4 contains solidMailer header allocation limits, modified\n"
        "on 2026-12-11. Its original Apache-2.0 OR MIT licensing is retained.\n"
        "Patch details and corresponding source: vendor/mail-parser/SOLIDMAILER-PATCH.md\n"
        "in https://github.com/solidmailer/solidmailer.\n",
        "\nDEPENDENCIES\n============\n",
    ]
    packages = sorted(report["crates"], key=lambda row: (row["package"]["name"], row["package"]["version"]))
    for row in packages:
        package = row["package"]
        if package["name"] == "solidmailer":
            continue
        output.append(f'\n{package["name"]} {package["version"]}\nLicense expression: {row["license"]}\n')
        if package.get("repository"):
            output.append(f'Source: {package["repository"]}\n')
    output.append("\nDEPENDENCY LICENSE TEXTS AND ATTRIBUTIONS\n=========================================\n")
    for license in report["licenses"]:
        used = sorted({f'{entry["crate"]["name"]} {entry["crate"]["version"]}' for entry in license["used_by"] if entry["crate"]["name"] != "solidmailer"})
        if not used:
            continue
        output.extend([f'\n{license["name"]} ({license["id"]})\n', "Used by: " + ", ".join(used) + "\n\n", license["text"], "\n"])
    output.append(f"\nRUST STANDARD LIBRARY\n=====================\n{version}\nSource: https://github.com/rust-lang/rust/tree/1.100.1\n\n")
    rust = PlainText()
    rust.feed((args.rust_docs / "COPYRIGHT-library.html").read_text())
    output.append("".join(rust.output))
    for path in sorted((args.rust_docs / "licenses").glob("*.txt")):
        output.extend([f"\nRust license text: {path.name}\n\n", path.read_text(), "\n"])
    output.extend(["\nMUSL C RUNTIME\n==============\n", args.musl_notice.read_text(), "\n"])
    output.extend(["\nUNICODE DATA\n============\n", (REPO / "docs/licenses/UNICODE.txt").read_text(), "\n"])
    frontend = REPO / "web/THIRD-PARTY-NOTICES.txt"
    if frontend.is_file():
        output.extend(["\nBROWSER APPLICATION\n===================\n", frontend.read_text(), "\n"])
    text = "".join(output)
    text = "\n".join(line.rstrip() for line in text.splitlines()).rstrip() + "\n"
    if "/root/solidmailer/" in text:
        parser.error("generated notices unexpectedly contain a development filesystem path")
    args.output.write_text(text)
    print(f"Wrote {args.output.name}: {len(packages) - 1} dependency packages, {len(text.encode())} bytes")


if __name__ == "__main__":
    main()
