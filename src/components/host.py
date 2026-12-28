"""Linux package adapter embedded in the installed, signed solidMailer CLI.

Run with an isolated Python interpreter. Web requests are empty marker names
from a closed set. No command, package name, path or URL comes from the caller.
"""
import contextlib
import datetime
import fcntl
import http.client
import json
import os
from pathlib import Path
import pwd
import re
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path("/opt/solidmailer")
BINARY = str(ROOT / "current/solidmailer")
STATUS = ROOT / "components.json"
DATA = Path("/var/lib/solidmailer")
ACTIONS = ("disable", "enable", "check", "clamav", "rspamd", "postgresql", "solidmailer")
LABELS = ("clamav", "rspamd", "postgresql")
# The first package represents the installed engine. Upgrade related packages
# only when already present. No generic PostgreSQL meta-package is upgraded.
PACKAGES = {
    "apt": (("clamav-daemon", "clamav-freshclam", "clamav", "clamav-base"),
            ("rspamd",), ("postgresql-19", "postgresql-client-19")),
    "dnf": (("clamd", "clamav-freshclam", "clamav", "clamav-lib"),
            ("rspamd",), ("postgresql19-server", "postgresql19", "postgresql19-libs")),
    "apk": (("clamav-daemon", "freshclam", "clamav-lib"),
            ("rspamd", "rspamd-libs", "rspamd-openrc"),
            ("postgresql19", "postgresql19-client", "postgresql19-openrc")),
    "zypper": (("clamav",), ("rspamd",), ("postgresql19-server", "postgresql19")),
    "pacman": (("clamav",), ("rspamd",), ("postgresql",)),
}
FAMILIES = {"ubuntu": "apt", "debian": "apt", "alpine": "apk",
            "rocky": "dnf", "almalinux": "dnf", "rhel": "dnf", "centos": "dnf", "fedora": "dnf",
            "opensuse-leap": "zypper", "opensuse-tumbleweed": "zypper", "arch": "pacman"}


class Failure(Exception):
    """Only these fixed, non-sensitive errors are published in status."""


def command(*args, codes=(0,), changing=False):
    # Never interrupt an in-flight package transaction on a slow server.
    try:
        proc = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, errors="replace",
                              timeout=None if changing else 180)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise Failure("command_failed") from exc
    if proc.returncode not in codes:
        # Keep package manager diagnostics in the root service log only.
        print(args[0], "exit", proc.returncode, proc.stderr[-1000:], file=sys.stderr)
        raise Failure("command_failed")
    return proc.stdout


def family():
    fields = Path("/etc/os-release").read_text().splitlines()
    distro = next((s[3:].strip('"') for s in fields if s.startswith("ID=")), "")
    if distro not in FAMILIES:
        raise Failure("unsupported_os")
    return FAMILIES[distro], distro


def version(value):
    if value and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9:._+~^-]{0,127}", value):
        return value
    return None


def refresh(manager):
    if manager == "apt":
        command("apt-get", "-o", "APT::Update::Error-Mode=any", "update")
    elif manager == "dnf":
        command("dnf", "-q", "--refresh", "makecache")
    elif manager == "apk":
        command("apk", "update")
    elif manager == "zypper":
        command("zypper", "--non-interactive", "refresh")
    # Arch deliberately uses the current sync DB. Never pacman -Sy alone.


def apt_versions(output):
    """Read only the exact candidate's source suites. Ignore older security builds."""
    installed = candidate = current = None
    security = False
    for line in output.splitlines():
        fields = line.split()
        if fields[:1] == ["Installed:"]:
            installed = version(fields[-1])
        elif fields[:1] == ["Candidate:"]:
            candidate = version(fields[-1])
        elif re.fullmatch(r"\s+(?:\*\*\* )?\S+\s+-?\d+\s*", line):
            current = fields[-2]
        elif candidate and current == candidate and len(fields) >= 5 and fields[-1] == "Packages":
            suite = fields[-3].split("/", 1)[0]
            if re.fullmatch(r"[a-z]+-security", suite):
                security = True
    return installed, candidate, security


def apk_versions(output):
    current = installed = candidate = None
    for line in output.splitlines():
        if line.startswith("  ") and line.endswith(":"):
            current = version(line.strip()[:-1])
        elif line.strip().endswith("lib/apk/db/installed"):
            installed = current
        elif line.startswith("    ") and current and not candidate:
            candidate = current
    return installed, candidate, False


def rpm_installed(name):
    value = command("rpm", "-q", "--qf", "%{VERSION}-%{RELEASE}", name, codes=(0, 1))
    return version(value.strip())


def query(manager, name):
    if manager == "apt":
        return apt_versions(command("apt-cache", "policy", name))
    if manager == "apk":
        return apk_versions(command("apk", "--no-network", "policy", name))
    if manager == "pacman":
        installed = command("pacman", "-Q", name, codes=(0, 1)).split()
        info = command("pacman", "-Si", name, codes=(0, 1))
        match = re.search(r"^Version\s+:\s*(\S+)", info, re.M)
        return (version(installed[1]) if len(installed) == 2 else None,
                version(match[1]) if match else None, False)
    installed = rpm_installed(name)
    if not installed:
        return None, None, False
    if manager == "dnf":
        def candidates(*options):
            result = command("dnf", "-q", "-C", "repoquery", "--upgrades", *options,
                             "--queryformat", "%{version}-%{release}", name)
            return [v for v in result.splitlines() if version(v)]
        newer = candidates("--latest-limit", "1")
        candidate = newer[0] if newer else installed
        return installed, candidate, bool(newer and candidate in candidates("--security"))
    result = command("zypper", "--non-interactive", "--no-refresh", "list-updates", "-t", "package")
    for line in result.splitlines():
        fields = [s.strip() for s in line.split("|")]
        if len(fields) >= 6 and fields[2] == name:
            return installed, version(fields[4]), False
    return installed, installed, False


def newer(manager, installed, candidate):
    if not installed or not candidate or installed == candidate:
        return False
    if manager == "apt":
        return subprocess.run(["dpkg", "--compare-versions", installed, "lt", candidate],
                              check=False).returncode == 0
    if manager == "apk":
        return command("apk", "version", "-t", installed, candidate).strip() == "<"
    if manager == "pacman":
        return command("vercmp", installed, candidate).strip() == "-1"
    return True  # dnf --upgrades / zypper list-updates only return upgrades


def unsupported(label, installed):
    if not installed:
        return False
    match = re.match(r"^(?:\d+:)?(\d+)\.(\d+)", installed)
    if not match:
        return True
    major, minor = map(int, match.groups())
    if label == "postgresql":
        return major != 19
    if label == "clamav":
        return ((major, minor) < (1, 4)
                or ((major, minor) == (1, 4) and datetime.date.today() >= datetime.date(2028, 8, 15)))
    # Older upstream branches may still receive vendor backports.
    return major < 4


def allowed(name, label):
    if label == "clamav":
        return name in PACKAGES["apt"][0] or re.fullmatch(r"libclamav\d+(?:t64)?", name)
    return name in PACKAGES["apt"][LABELS.index(label)]


def apt_plan(text, label, automatic):
    changes = []
    for line in text.splitlines():
        if line.startswith(("Remv ", "Purg ")):
            raise Failure("unsafe_plan")
        if not line.startswith("Inst "):
            continue
        match = re.match(r"Inst ([\w.+-]+)(?::[\w-]+)? \[.+?\] \((\S+)", line)
        if not match or not allowed(match[1], label):
            raise Failure("unsafe_plan")
        name, target = match.groups()
        if label == "postgresql" and not pg19(target):
            raise Failure("pg_major")
        if automatic:
            previous, candidate, security = query("apt", name)
            if not previous or not security or candidate != target:
                raise Failure("unclassified")
        changes.append(name)
    if not changes:
        raise Failure("no_plan")


def pg19(value):
    return bool(value and re.match(r"^(?:\d+:)?19\.", value))


def upgrade(manager, label, selected, automatic):
    names = [name for name, _ in selected]
    # Last-line guard even if called outside the normal discovery flow.
    if not names or not set(names) <= set(PACKAGES[manager][LABELS.index(label)]):
        raise Failure("unsafe_plan")
    if label == "postgresql" and not all(pg19(v) for _, v in selected):
        raise Failure("pg_major")
    if automatic and manager not in ("apt", "dnf"):
        raise Failure("unclassified")
    if manager == "apt":
        args = ["apt-get", "--only-upgrade", "--no-install-recommends", "--no-remove",
                "-o", "Dpkg::Options::=--force-confold", "install"]
        pinned = [name + "=" + target for name, target in selected]
        apt_plan(command(*args, "--simulate", *pinned), label, automatic)
        command(*args, "-y", *pinned, changing=True)
    elif manager == "apk":
        command("apk", "--no-network", "upgrade", "--simulate", *names)
        command("apk", "upgrade", *names, changing=True)
    elif manager == "dnf":
        args = ["dnf", "-y", "--setopt=install_weak_deps=False", "--best"]
        if label != "postgresql":
            args.append("--exclude=postgresql*")
        if automatic:
            args.append("--security")
        command(*args, "upgrade", *names, changing=True)
    elif manager == "zypper":
        command("zypper", "--non-interactive", "--no-refresh", "update", *names, changing=True)
    else:
        raise Failure("manual_only")


def private_file(path, content, mode):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as out:
        out.write(content)
        out.flush()
        os.fchmod(out.fileno(), mode)
        os.fsync(out.fileno())
    os.replace(out.name, path)


def save(state):
    private_file(STATUS, json.dumps(state, sort_keys=True) + "\n", 0o644)


def read_status():
    if not STATUS.exists():
        return {}
    meta = STATUS.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise Failure("unsafe_state")
    return json.loads(STATUS.read_text())


@contextlib.contextmanager
def lock(name):
    fd = os.open(ROOT / name, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Failure("busy") from exc
        yield
    finally:
        os.close(fd)


def setup(state, managed, systemd):
    if not set(managed) <= set(LABELS):
        raise Failure("invalid_setup")
    # Standard package names and service units only. Existing third-party
    # scanners or remote database servers are read-only unless adopted by root.
    if systemd:
        base = Path("/etc/systemd/system")
        private_file(base / "solidmailer-components.service", """[Unit]
Description=Check solidMailer component maintenance
After=network-online.target solidmailer.service
[Service]
Type=oneshot
ExecCondition=/bin/sh -c '/opt/solidmailer/current/solidmailer update --help | grep -q -- --components'
ExecStart=/opt/solidmailer/current/solidmailer update --components --scheduled
TimeoutStartSec=infinity
Nice=10
""", 0o644)
        private_file(base / "solidmailer-components.timer", """[Unit]
Description=Handle solidMailer maintenance requests
[Timer]
OnActiveSec=1min
OnUnitInactiveSec=1min
AccuracySec=10s
[Install]
WantedBy=timers.target
""", 0o644)
        command("systemctl", "daemon-reload")
        command("systemctl", "enable", "--now", "solidmailer-components.timer")
        delay = 1
    else:
        folder = Path("/etc/periodic/15min")
        delay = 15
        # A compatible rollback to an older binary leaves maintenance dormant.
        line = (BINARY + " update --help | grep -q -- --components || exit 0\n"
                "exec " + BINARY + " update --components --scheduled\n")
        if folder.is_dir():
            private_file(folder / "solidmailer-components", "#!/bin/sh\n" + line, 0o755)
        else:
            folder = Path("/etc/cron.d")
            folder.mkdir(mode=0o755, exist_ok=True)
            private_file(folder / "solidmailer-components", "* * * * * root " + line.replace("0\nexec", "0; exec"), 0o644)
            delay = 1
    state.update(managed=managed, interval=delay, automatic=False, running=None,
                 error=None, checked=None, attempted=0, automatic_at=0)


def map_times(path):
    # Inspect only the fixed binary headers of Rspamd's HTTP cache. The
    # cached source timestamp and local refresh (including HTTP 304) differ.
    published = refreshed = 0
    now = time.time() + 300
    try:
        directory = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        return 0, 0
    try:
        with os.scandir(directory) as entries:
            for index, entry in enumerate(entries):
                if index >= 4096:
                    break
                if not re.fullmatch(r"[a-fA-F0-9]{20,64}\.map", entry.name):
                    continue
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    fd = os.open(entry.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                                 dir_fd=directory)
                    with os.fdopen(fd, "rb") as f:
                        meta = os.fstat(fd)
                        if not stat.S_ISREG(meta.st_mode) or meta.st_size <= 40:
                            continue
                        header = f.read(40)
                    if len(header) != 40:
                        continue
                    magic, offset, modified, _, length = struct.unpack("=8sQQQQ", header)
                    if magic not in (b"rmcd2000", b"rmcd2001") or not 40 + length <= offset < meta.st_size:
                        continue
                    if 0 < meta.st_mtime <= now:
                        refreshed = max(refreshed, int(meta.st_mtime))
                    if 0 < modified <= now:
                        published = max(published, modified)
                except OSError:
                    continue
    finally:
        os.close(directory)
    return published, refreshed


def freshness(state):
    times = [map_times(p) for p in ("/var/lib/rspamd", "/var/cache/rspamd", "/var/lib/rspamd/maps")]
    state["map_published"] = max(t[0] for t in times) or None
    state["map_refreshed"] = max(t[1] for t in times) or None
    newest = 0
    for folder in ("/var/lib/solidmailer-clamav", "/var/lib/clamav"):
        for name in ("daily.cld", "daily.cvd"):
            try:
                meta = (Path(folder) / name).lstat()
                if stat.S_ISREG(meta.st_mode) and meta.st_size and meta.st_mtime < time.time() + 300:
                    newest = max(newest, int(meta.st_mtime))
            except OSError:
                continue
    state["signature_file"] = newest or None
    state["sampled"] = int(time.time())


def probe(port, path):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        conn.request("GET", path)
        response = conn.getresponse()
        return response.status == 200 and (path != "/ping" or response.read(16).strip() == b"pong")
    finally:
        conn.close()


def healthy(label):
    if not probe(8080, "/readyz"):
        return False
    if label == "rspamd":
        return probe(11333, "/ping")
    if label == "clamav":
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(4)
            s.connect("/run/clamav/clamd.ctl")
            s.sendall(b"zINSTREAM\0\0\0\0\x02ok\0\0\0\0")
            return s.makefile("rb").read(11) == b"stream: OK\0"
    if label == "postgresql":
        command(BINARY, "check")
    return True


def wait_healthy(label, timeout):
    deadline = time.monotonic() + timeout
    while True:
        try:
            if healthy(label):
                return
        except (OSError, Failure, http.client.HTTPException):
            pass
        if time.monotonic() >= deadline:
            raise Failure("health_failed")
        time.sleep(2)


def restart(label, manager, systemd):
    if label == "clamav":
        services = (("clamav-freshclam", "clamav-daemon") if systemd and manager == "apt"
                    else ("solidmailer-freshclam", "solidmailer-clamd"))
    elif label == "rspamd":
        services = ("rspamd",)
    else:
        services = ({"dnf": "postgresql-19", "apt": "postgresql@19-main"}.get(manager, "postgresql"),)
    for service in services:
        if systemd:
            command("systemctl", "restart", service + ".service", changing=True)
        else:
            command("rc-service", service, "restart", changing=True)


def inspect(state, manager):
    rows = []
    plans = {}
    for label, names in zip(LABELS, PACKAGES[manager]):
        available = []
        installed = candidate = None
        for name in names:
            current, target, security = query(manager, name)
            if name == names[0]:
                installed, candidate = current, target
                if not installed:
                    break
            if newer(manager, current, target):
                available.append((name, target, security))
        managed = label in state["managed"]
        major = label == "postgresql" and (not pg19(installed) or not pg19(candidate))
        eligible = (managed and bool(installed) and not major and manager != "pacman"
                    and state["distro"] != "opensuse-tumbleweed")
        rows.append(dict(name=label, installed=installed, candidate=candidate, managed=managed,
                         unsupported=unsupported(label, installed) or (managed and not installed),
                         available=bool(available), updatable=eligible and bool(available),
                         security=any(it[2] for it in available)))
        if eligible and available:
            plans[label] = available
    state["packages"] = rows
    return plans


def apply(state, manager, systemd, label, changes, automatic):
    plan = [(name, target) for name, target, security in changes if not automatic or security]
    if not plan:
        return
    wait_healthy(label, 0)
    state["running"] = label
    save(state)
    upgrade(manager, label, plan, automatic)
    restart(label, manager, systemd)
    wait_healthy(label, 600 if label == "clamav" else 120)
    for name, target in plan:
        installed, _, _ = query(manager, name)
        if installed != target:
            raise Failure("version_mismatch")
    state.setdefault("updated", {})[label] = int(time.time())
    save(state)


# All paths and marker names are determined here, independent of the web process.
def tuning_options():
    for depth in (8, 12, 17, 24):
        for size in (100, 200, 300, 400):
            for threads in (1, 2, 3, 4):
                for checks in (4, 8, 12, 24):
                    yield f"tune-clamav-{depth}-{size}-{threads}-{checks}", ("clamav", depth, size, threads, checks)
    for count in range(1, 5):
        for dns in range(3):
            yield f"tune-rspamd-{count}-{dns}", ("rspamd", count, dns)


TUNING = dict(tuning_options())


def scanner_files(label, manager, systemd):
    if label == "clamav":
        base = Path("/etc/clamav" if manager == "apt" and systemd else "/etc/solidmailer-clamav")
        return [base / "clamd.conf", base / "freshclam.conf"]
    base = Path("/etc/rspamd/override.d")
    return [base / "worker-normal.inc", base / "options.inc"]


def original(path):
    for directory in path.parents:
        meta = directory.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise Failure("unsafe_state")
    try:
        meta = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022 or meta.st_size > 131072:
        raise Failure("unsafe_state")
    return (path.read_text(), stat.S_IMODE(meta.st_mode), meta.st_gid)


def replace_options(previous, pairs):
    if previous is None:
        raise Failure("missing_configuration")
    keys = {key.lower() for key in pairs}
    lines = [line for line in previous[0].splitlines()
             if not line.split() or line.split()[0].lower() not in keys]
    return '\n'.join(lines + [key + ' ' + str(value) for key, value in pairs.items()]) + '\n'


def config_file(path, content, previous):
    if content is None:
        path.unlink(missing_ok=True)
    else:
        private_file(path, content, previous[1] if previous else 0o644)
        if previous:
            os.chown(path, 0, previous[2])


def tune(state, action, manager, systemd):
    label, *values = TUNING[action]
    if label not in state["managed"]:
        raise Failure("manual_only")
    paths = scanner_files(label, manager, systemd)
    old = [original(path) for path in paths]
    if label == "clamav":
        depth, size, threads, checks = values
        edits = [replace_options(old[0], {"MaxRecursion": depth, "MaxScanSize": str(size) + "M", "MaxThreads": threads}),
                 replace_options(old[1], {"Checks": checks})]
    else:
        count, dns = values
        # Preserve distribution settings and refuse to replace local customizations.
        if old[0] is None or not re.fullmatch(r'bind_socket = "127\.0\.0\.1:11333";\nenabled = true;\ncount = [1-4];\n', old[0][0]):
            raise Failure("manual_only")
        if old[1] and not old[1][0].startswith("# solidmailer managed DNS\n"):
            if dns or "rspamd" in state.get("tuning", {}):
                raise Failure("manual_only")
            paths, old = paths[:1], old[:1]
        edits = [re.sub(r'count = [1-4];', f'count = {count};', old[0][0])]
        if len(paths) == 2:
            resolver = ("", "127.0.0.1", "127.0.0.53")[dns]
            if dns:
                # Reject an absent local resolver before applying changes.
                with socket.socket() as sock:
                    sock.settimeout(3)
                    sock.connect((resolver, 53))
            edits.append('# solidmailer managed DNS\ndns { nameserver = ["' + resolver + '"]; }\n' if dns else None)
    if label == "rspamd" and state.get("rspamd_port", 11333) != 11333:
        raise Failure("manual_only")
    wait_healthy(label, 0)
    try:
        for path, content, previous in zip(paths, edits, old):
            config_file(path, content, previous)
        if label == "rspamd":
            command("rspamadm", "configtest")
        restart(label, manager, systemd)
        wait_healthy(label, 300 if label == "clamav" else 45)
    except Exception:
        for path, previous in zip(paths, old):
            config_file(path, previous[0] if previous else None, previous)
        try:
            restart(label, manager, systemd)
            wait_healthy(label, 300 if label == "clamav" else 45)
        except Exception as exc:
            raise Failure("restore_failed") from exc
        raise Failure("scanner_restored")
    state.setdefault("tuning", {})[label] = values


def pending():
    # Consume names only, through a directory fd. Do not follow links or
    # read any bytes from the service's data directory as root.
    who = pwd.getpwnam("solidmailer").pw_uid
    try:
        folder = os.open(DATA, os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    try:
        if os.fstat(folder).st_uid != who:
            raise Failure("unsafe_state")
        for action in (*ACTIONS, *TUNING):
            name = ".component-" + action
            try:
                meta = os.stat(name, dir_fd=folder, follow_symlinks=False)
                if stat.S_ISDIR(meta.st_mode):
                    continue
                os.unlink(name, dir_fd=folder)
                if (meta.st_uid == who and stat.S_ISREG(meta.st_mode)
                        and meta.st_size == 0 and 0 <= time.time() - meta.st_mtime <= 3600):
                    return action
            except FileNotFoundError:
                continue
    finally:
        os.close(folder)
    return None


def process(state, action, manager, systemd, now):
    if action in TUNING:
        with lock(".update.lock"):
            tune(state, action, manager, systemd)
        return
    if action in ("enable", "disable"):
        if action == "enable" and not state["security_supported"]:
            raise Failure("unclassified")
        state["automatic"] = action == "enable"
        return
    if action == "solidmailer":
        wait_healthy(action, 0)
        # Reuse the pinned signature verifier, backup, lock and rollback logic.
        command(BINARY, "update", changing=True)
        wait_healthy(action, 120)
        state.setdefault("updated", {})[action] = int(time.time())
        return
    automatic = action == "daily"
    if not automatic and action not in ("check", "all", *LABELS):
        raise Failure("invalid_action")
    with lock(".update.lock"):
        state["attempted"] = now
        state["repository_error"] = True
        save(state)
        refresh(manager)
        plans = inspect(state, manager)
        state.update(checked=int(time.time()), repository_error=False)
        if action == "check":
            return
        if automatic:
            if not state["automatic"] or not state["security_supported"]:
                return
            state["automatic_at"] = now
        if action in LABELS and action not in plans:
            row = next(r for r in state["packages"] if r["name"] == action)
            if not row["managed"] or row["available"] or not row["installed"]:
                raise Failure("manual_only")
        try:
            for label, changes in plans.items():
                if action in ("daily", "all", label):
                    # Only manually upgrade PostgreSQL, even within version 19.
                    if automatic and label == "postgresql":
                        continue
                    apply(state, manager, systemd, label, changes, automatic)
        finally:
            inspect(state, manager)


def main(action, managed):
    if os.geteuid() != 0:
        raise Failure("root_required")
    for folder in (ROOT.parent, ROOT):
        meta = folder.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
            raise Failure("unsafe_state")
    os.chdir("/")
    os.umask(0o022)
    manager, distro = family()
    systemd = Path("/run/systemd/system").is_dir()
    with lock(".components.lock"):
        state = read_status()
        now = int(time.time())
        if action != "setup" and not state:
            raise Failure("setup_required")
        state.update(manager=manager, distro=distro, security_supported=manager in ("apt", "dnf"))
        if not state["security_supported"]:
            state["automatic"] = False
        if action == "setup":
            setup(state, managed, systemd)
            state["repository_error"] = False
            state["packages"] = []
            try:
                inspect(state, manager)
            except Failure:
                state["repository_error"] = True
            freshness(state)
            save(state)
            print("Component worker enabled. Automatic security updates are off.")
            return
        scheduled = action == "scheduled"
        if scheduled:
            if state.get("running"):
                # The worker lock is ours, so a recorded running job was interrupted.
                state.update(error="interrupted", running=None, automatic=False)
                save(state)
                return
            request = pending()
            if request:
                action = request
            elif now - state["attempted"] >= (3600 if state["repository_error"] else 86400):
                action = "daily"
            else:
                if now - state.get("sampled", 0) >= 900:
                    freshness(state)
                    save(state)
                return
        state.update(running=action, started=now, error=None, last_action=action)
        save(state)
        try:
            if scheduled and action not in ("disable", "enable", "daily"):
                requests = state.setdefault("requests", {})
                limit = "tune" if action in TUNING else action
                if now - requests.get(limit, 0) < 900:
                    raise Failure("rate_limit")
                requests[limit] = now
                save(state)
            process(state, action, manager, systemd, now)
        except Exception as exc:
            state["error"] = str(exc) if isinstance(exc, Failure) else "command_failed"
            if state["error"] in ("health_failed", "version_mismatch"):
                state["automatic"] = False
            raise
        finally:
            freshness(state)
            state.update(running=None, finished=int(time.time()))
            save(state)
        if not scheduled:
            print(json.dumps(state, indent=2))


if __name__ == "__main__":
    try:
        main(sys.argv[1], sys.argv[2:])
    except Failure as error:
        print("Component maintenance failed:", str(error), file=sys.stderr)
        sys.exit(1)
