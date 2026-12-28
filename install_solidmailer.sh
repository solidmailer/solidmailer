#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Universal solidMailer Linux installer. Run on the intended mail-server host.
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
umask 077

sm_version=latest
sm_bundle=
sm_database_file=
sm_start=yes
sm_rspamd=yes
sm_rspamd_managed=no
sm_clamav=yes
sm_root=/opt/solidmailer
sm_tmp=
sm_stage=
sm_locked=no

fail() { printf 'solidMailer: %s\n' "$*" >&2; exit 1; }
usage() {
    cat <<'HELP'
Usage: sh install_solidmailer.sh [--version 0.3.4] [--database-url-file /private/file]
                                [--release-dir /path/to/signed/release]
                                [--no-start] [--without-rspamd] [--without-clamav]

Installs a verified release, PostgreSQL 19, Rspamd and ClamAV, a private
service account and a systemd/OpenRC service. Complete setup in the web panel
using the one-time token printed after installation.

--database-url-file  Use an existing PostgreSQL 19 database instead of creating one.
--release-dir        Use locally supplied signed release assets (offline assets).
--without-rspamd     Skip Rspamd spam filtering.
--without-clamav     Skip ClamAV and FreshClam antivirus protection.
--no-start           Install solidMailer without starting its service.
HELP
}
while [ "$#" -gt 0 ]; do
    case "$1" in
        --version) [ "$#" -ge 2 ] || fail 'Missing version'; sm_version=$2; shift 2 ;;
        --database-url-file) [ "$#" -ge 2 ] || fail 'Missing database URL file'; sm_database_file=$2; shift 2 ;;
        --release-dir) [ "$#" -ge 2 ] || fail 'Missing signed release directory'; sm_bundle=$2; shift 2 ;;
        --no-start) sm_start=no; shift ;;
        --without-rspamd) sm_rspamd=no; shift ;;
        --without-clamav) sm_clamav=no; shift ;;
        -h|--help) usage; exit 0 ;;
        *) fail "Unknown argument: $1" ;;
    esac
done
[ "$(uname -s)" = Linux ] || fail 'Linux is required'
[ "$(id -u)" = 0 ] || fail 'Run this installer as root'
[ ! -e /etc/solidmailer/config.toml ] || fail 'solidMailer is already configured. Use solidmailer update.'
for sm_existing in /etc/solidmailer /var/lib/solidmailer; do
    if [ -e "$sm_existing" ] || [ -L "$sm_existing" ]; then
        fail "Existing state at $sm_existing must be reviewed before a fresh installation"
    fi
done
if [ -e /usr/local/bin/solidmailer ] || [ -L /usr/local/bin/solidmailer ]; then
    fail '/usr/local/bin/solidmailer already exists'
fi
[ -r /etc/os-release ] || fail 'Cannot identify this Linux distribution'
# /etc/os-release is supplied by the operating system and controlled by root.
# shellcheck disable=SC1091
. /etc/os-release
case "$(uname -m)" in
    x86_64) sm_arch=x86_64; sm_target=x86_64-unknown-linux-musl ;;
    aarch64|arm64) sm_arch=aarch64; sm_target=aarch64-unknown-linux-musl ;;
    *) fail 'Supported CPU architectures: x86_64 and aarch64' ;;
esac
case "${ID:-}" in
    ubuntu|debian) sm_family=apt ;;
    rocky|almalinux|rhel|centos) sm_family=rpm ;;
    fedora) sm_family=fedora ;;
    alpine) sm_family=alpine ;;
    arch) sm_family=arch ;;
    opensuse-leap|opensuse-tumbleweed) sm_family=suse ;;
    *) fail "Unsupported distribution: ${ID:-unknown}. See the installation support matrix." ;;
esac
if [ -d /run/systemd/system ]; then sm_manager=systemd
elif [ -d /run/openrc ]; then sm_manager=openrc
else fail 'A running systemd or OpenRC service manager is required'; fi
if [ "$sm_manager" = systemd ]; then
    [ "$(systemctl show -p LoadState --value solidmailer.service)" = not-found ] || fail 'A solidmailer.service unit already exists'
elif [ -e /etc/init.d/solidmailer ] || [ -L /etc/init.d/solidmailer ]; then
    fail 'A solidmailer OpenRC service already exists'
fi
case "$sm_family" in
    apt)
        case "${VERSION_CODENAME:-}" in jammy|noble|resolute|bookworm|trixie|forky|sid) : ;; *) fail 'This Debian/Ubuntu release is not supported by PGDG' ;; esac ;;
    rpm)
        sm_os_major=${VERSION_ID%%.*}
        case "$sm_os_major" in 9|10) : ;; *) fail 'PGDG setup requires Enterprise Linux 9 or 10' ;; esac ;;
    fedora) [ "$sm_arch" = x86_64 ] || fail 'The Fedora installer currently requires x86_64 PGDG packages' ;;
    arch)
        # Use the package index for the installed system. Refreshing only the
        # index can install libraries incompatible with the rolling base OS.
        sm_arch_pg=$(LC_ALL=C pacman -Si postgresql | awk '$1 == "Version" {print $3; exit}')
        case "$sm_arch_pg" in 19.*) : ;; *) fail 'The configured repositories must provide PostgreSQL 19 before installing' ;; esac ;;
esac

mkdir /run/solidmailer-install.lock 2>/dev/null || fail 'Another installer is running (lock: /run/solidmailer-install.lock)'
sm_locked=yes
cleanup() {
    case "$sm_tmp" in /tmp/solidmailer-install.*) rm -rf -- "$sm_tmp" ;; esac
    case "$sm_stage" in /opt/solidmailer/releases/.install.*) rm -rf -- "$sm_stage" ;; esac
    if [ "$sm_locked" = yes ]; then rmdir /run/solidmailer-install.lock 2>/dev/null || :; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
sm_tmp=$(mktemp -d /tmp/solidmailer-install.XXXXXXXX)
printf 'Installing solidMailer on %s (%s), %s\n' "${PRETTY_NAME:-$ID}" "$sm_arch" "$sm_manager"

case "$sm_family" in
    apt) apt-get update; DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ca-certificates curl openssl python3 gnupg util-linux ;;
    rpm|fedora) dnf install -y ca-certificates curl openssl python3 gnupg2 util-linux shadow-utils ;;
    alpine) apk add --no-cache ca-certificates curl openssl python3 su-exec libcap-utils ;;
    arch) pacman -S --needed --noconfirm ca-certificates curl openssl python util-linux shadow ;;
    suse) zypper --non-interactive install ca-certificates curl openssl python3 util-linux shadow ;;
esac
openssl version | python3 -I -c 'import sys; v=sys.stdin.read().split(); assert len(v)>1 and v[0]=="OpenSSL" and int(v[1].split(".")[0])>=3, "OpenSSL 3 or newer is required"'

if [ "$sm_manager" = openrc ]; then
    case "$sm_family" in
        apt) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends logrotate cron ;;
        rpm|fedora) dnf install -y logrotate cronie ;;
        alpine)
            apk add --no-cache logrotate
            if ! rc-service --exists crond && ! rc-service --exists cron; then
                apk add --no-cache busybox-openrc
            fi
            ;;
        arch) pacman -S --needed --noconfirm logrotate cronie ;;
        suse) zypper --non-interactive install logrotate cron ;;
    esac
fi

# Check conflicts before provisioning a database or installing any mail service.
python3 -I - "$sm_clamav" <<'PY'
import sys
import socket
import os
for port in (25,80,110,143,443,465,587,993,995,8080,8443):
    families=[(socket.AF_INET,"127.0.0.1" if port==8080 else "0.0.0.0")]
    if socket.has_ipv6 and port!=8080: families.append((socket.AF_INET6,"::"))
    for family,host in families:
        s=socket.socket(family,socket.SOCK_STREAM)
        try:
            if family==socket.AF_INET6: s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,1)
            s.bind((host,port))
        except OSError as e:
            if e.errno not in (97,99): raise SystemExit(f"Port {port} is already in use; resolve the conflict before installing solidMailer")
        finally: s.close()
av=sys.argv[1]=="yes"
space=os.statvfs("/var")
if space.f_bavail*space.f_frsize<(5 if av else 2)*1024**3:
    raise SystemExit("Allow 5 GiB free in /var for ClamAV or use --without-clamav (2 GiB minimum)" if av else "At least 2 GiB of free space in /var is required")
if av:
    ram=int(open("/proc/meminfo").readline().split()[1])
    if ram<2800*1024:
        raise SystemExit("ClamAV needs approximately 3 GiB RAM. Use a larger VPS or --without-clamav")
    if ram<4*1024**2:
        print("Allow at least 4 GiB RAM for solidMailer with both local scanners.",file=sys.stderr)
PY

fetch() { curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 --max-filesize "$3" --output "$2" "$1"; }
pgdg_key() {
    fetch "$1" "$sm_tmp/pgdg.asc" 32768
    gpg --homedir "$sm_tmp" --batch --show-keys --with-colons "$sm_tmp/pgdg.asc" |
        awk -F: '$1 == "pub" { primary=1; next } $1 == "fpr" && primary { print $10; primary=0 }' > "$sm_tmp/pgdg.fpr"
    [ "$(cat "$sm_tmp/pgdg.fpr")" = "$2" ] || fail 'Unexpected PGDG primary signing key'
}
if [ -n "$sm_bundle" ]; then
    [ -d "$sm_bundle" ] || fail 'Signed release directory not found'
    cp -- "$sm_bundle/manifest.json" "$sm_tmp/manifest.json"
    cp -- "$sm_bundle/manifest.json.sig" "$sm_tmp/manifest.json.sig"
else
    if [ "$sm_version" = latest ]; then
        fetch https://api.github.com/repos/solidmailer/solidmailer/releases/latest "$sm_tmp/latest.json" 1048576
        sm_version=$(python3 -I - "$sm_tmp/latest.json" <<'PY'
import json,re,sys
r=json.load(open(sys.argv[1])); v=r["tag_name"]
assert not r["draft"] and not r["prerelease"] and re.fullmatch(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)",v),"A stable release is required"
print(v[1:])
PY
)
    fi
    python3 -I -c 'import re,sys; assert re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)",sys.argv[1]),"Invalid version"' "$sm_version"
    sm_release="https://github.com/solidmailer/solidmailer/releases/download/v$sm_version"
    fetch "$sm_release/manifest.json" "$sm_tmp/manifest.json" 65536
    fetch "$sm_release/manifest.json.sig" "$sm_tmp/manifest.json.sig" 64
fi
cat > "$sm_tmp/release-public-key.pem" <<'KEY'
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAWhZ09YcNrGDClflGRAGBa5ax8WZjmOKxcw+iHpemrZM=
-----END PUBLIC KEY-----
KEY
openssl pkeyutl -verify -pubin -inkey "$sm_tmp/release-public-key.pem" -rawin -in "$sm_tmp/manifest.json" -sigfile "$sm_tmp/manifest.json.sig" >/dev/null || fail 'Release signature verification failed'
python3 -I - "$sm_tmp" "$sm_target" "$sm_version" <<'PY'
import json,re,pathlib,sys
root=pathlib.Path(sys.argv[1]); data=(root/"manifest.json").read_bytes(); assert len(data)<=65536
m=json.loads(data); assert set(m)=={"format","repository","version","database_schema","assets"}
assert m["format"]==1 and m["repository"]=="solidmailer/solidmailer" and m["database_schema"] in (5,6)
v=m["version"]; assert re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)",v)
assert sys.argv[3] in ("latest",v),"Requested version and signed manifest disagree"
assert 1<=len(m["assets"])<=4
targets=set(); selected=None
for a in m["assets"]:
    assert set(a)=={"target","name","size","sha256","binary_sha256"}
    assert a["target"] in ("x86_64-unknown-linux-musl","aarch64-unknown-linux-musl") and a["target"] not in targets
    targets.add(a["target"])
    assert a["name"]==f'solidmailer-v{v}-{a["target"]}.tar.gz'
    assert type(a["size"]) is int and 0<a["size"]<=160*1024**2
    assert all(re.fullmatch(r"[0-9a-f]{64}",a[k]) for k in ("sha256","binary_sha256"))
    if a["target"]==sys.argv[2]: selected=a
assert selected is not None,"Release has no asset for this CPU"
for k in ("name","size","sha256","binary_sha256"): (root/k).write_text(str(selected[k]))
(root/"version").write_text(v)
PY
sm_version=$(cat "$sm_tmp/version")
sm_asset=$(cat "$sm_tmp/name")
sm_size=$(cat "$sm_tmp/size")
if [ -n "$sm_bundle" ]; then cp -- "$sm_bundle/$sm_asset" "$sm_tmp/release.tar.gz"
else fetch "$sm_release/$sm_asset" "$sm_tmp/release.tar.gz" "$sm_size"; fi
python3 -I - "$sm_tmp" <<'PY'
import hashlib,pathlib,sys
p=pathlib.Path(sys.argv[1]); f=p/"release.tar.gz"
assert f.stat().st_size==int((p/"size").read_text()),"Release length mismatch"
digest=hashlib.sha256()
with f.open("rb") as stream:
    for chunk in iter(lambda:stream.read(65536),b""): digest.update(chunk)
digest=digest.hexdigest()
assert digest==(p/"sha256").read_text(),"Release checksum mismatch"
PY

for sm_directory in /opt "$sm_root" "$sm_root/releases"; do
    if [ ! -e "$sm_directory" ] && [ ! -L "$sm_directory" ]; then install -d -m 755 "$sm_directory"; fi
    python3 -I - "$sm_directory" <<'PY'
import os,stat,sys
s=os.lstat(sys.argv[1]); assert stat.S_ISDIR(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0,"Installation paths must be root-owned directories without group/other write permission"
PY
done
[ ! -e "$sm_root/releases/v$sm_version" ] || fail 'Release directory already exists; inspect the previous installation attempt'
sm_stage=$(mktemp -d "$sm_root/releases/.install.XXXXXXXX")
python3 -I - "$sm_tmp" "$sm_stage" <<'PY'
import tarfile,pathlib,sys,hashlib,os
source=pathlib.Path(sys.argv[1]); dest=pathlib.Path(sys.argv[2]); seen=set()
with tarfile.open(source/"release.tar.gz",mode="r|gz") as archive:
    for entry in archive:
        assert entry.name in ("solidmailer","LICENSE","THIRD-PARTY-NOTICES.txt","README.md","release-public-key.pem") and entry.name not in seen and entry.isfile(),"Unsafe archive member"
        seen.add(entry.name); limit=256*1024**2 if entry.name=="solidmailer" else 16*1024**2 if entry.name=="THIRD-PARTY-NOTICES.txt" else 1024**2
        assert 0<=entry.size<=limit,"Oversized archive member"
        stream=archive.extractfile(entry); assert stream is not None
        with (dest/entry.name).open("xb") as output:
            total=0
            while chunk:=stream.read(65536):
                total+=len(chunk); assert total<=limit; output.write(chunk)
            assert total==entry.size; output.flush(); os.fsync(output.fileno())
assert {"solidmailer","LICENSE","THIRD-PARTY-NOTICES.txt"}<=seen,"Incomplete release archive"
digest=hashlib.sha256()
with (dest/"solidmailer").open("rb") as stream:
    for chunk in iter(lambda:stream.read(65536),b""): digest.update(chunk)
digest=digest.hexdigest()
assert digest==(source/"binary_sha256").read_text(),"Binary checksum mismatch"
PY
install -m 644 "$sm_tmp/manifest.json" "$sm_stage/manifest.json"
install -m 644 "$sm_tmp/manifest.json.sig" "$sm_stage/manifest.json.sig"
chmod 755 "$sm_stage/solidmailer" "$sm_stage"
[ "$("$sm_stage/solidmailer" --version)" = "solidmailer $sm_version" ] || fail 'Release binary version mismatch'
"$sm_stage/solidmailer" init --help | grep -q -- '--without-clamav' ||
    fail 'This release needs its matching install_solidmailer.sh. Download it from the same GitHub release.'

# Install a PostgreSQL client on every host and a server only for a local database.
case "$sm_family" in
    apt)
        pgdg_key https://www.postgresql.org/media/keys/ACCC4CF8.asc B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8
        install -m 644 "$sm_tmp/pgdg.asc" /usr/share/keyrings/solidmailer-pgdg.asc
        sm_deb_arch=$(dpkg --print-architecture)
        cat > /etc/apt/sources.list.d/solidmailer-pgdg.sources <<PGDG
Types: deb
URIs: https://apt.postgresql.org/pub/repos/apt
Suites: ${VERSION_CODENAME}-pgdg
Components: main
Architectures: $sm_deb_arch
Signed-By: /usr/share/keyrings/solidmailer-pgdg.asc
PGDG
        apt-get update
        if [ -z "$sm_database_file" ]; then DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-19 postgresql-client-19
        else DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends postgresql-client-19; fi
        sm_pg_bin=/usr/lib/postgresql/19/bin
        if [ -z "$sm_database_file" ]; then
            sm_pg_port=$(pg_lsclusters --no-header | awk '$1=="19" && $2=="main" {print $3}')
            [ -n "$sm_pg_port" ] || { pg_createcluster 19 main; sm_pg_port=$(pg_lsclusters --no-header | awk '$1=="19" && $2=="main" {print $3}'); }
            systemctl enable --now postgresql.service
            systemctl start postgresql@19-main.service
        fi
        ;;
    rpm|fedora)
        if [ "$sm_family" = rpm ]; then
            sm_repo="https://download.postgresql.org/pub/repos/yum/reporpms/EL-$sm_os_major-$sm_arch/pgdg-redhat-repo-latest.noarch.rpm"
            if [ "$sm_arch" = aarch64 ]; then
                sm_key=PGDG-RPM-GPG-KEY-AARCH64-RHEL
                sm_fingerprint=B031F89FC983E98262906B6E177B343BB9738825
            else
                sm_key=PGDG-RPM-GPG-KEY-RHEL
                sm_fingerprint=D4BF08AE67A0B4C7A1DBCCD240BCA2B408B40D20
            fi
        else
            sm_repo="https://download.postgresql.org/pub/repos/yum/reporpms/F-$VERSION_ID-$sm_arch/pgdg-fedora-repo-latest.noarch.rpm"
            sm_key=PGDG-RPM-GPG-KEY-Fedora
            sm_fingerprint=D4BF08AE67A0B4C7A1DBCCD240BCA2B408B40D20
        fi
        pgdg_key "https://download.postgresql.org/pub/repos/yum/keys/$sm_key" "$sm_fingerprint"
        fetch "$sm_repo" "$sm_tmp/pgdg-repo.rpm" 1048576
        rpm --dbpath "$sm_tmp/rpmdb" --initdb
        rpm --dbpath "$sm_tmp/rpmdb" --import "$sm_tmp/pgdg.asc"
        LC_ALL=C rpmkeys --dbpath "$sm_tmp/rpmdb" --checksig --verbose "$sm_tmp/pgdg-repo.rpm" > "$sm_tmp/rpmcheck" || fail 'PGDG repository RPM signature check failed'
        awk '/Signature/ && /: OK$/ { valid=1 } END { exit !valid }' "$sm_tmp/rpmcheck" || fail 'PGDG repository RPM has no verified signature'
        rpm --import "$sm_tmp/pgdg.asc"
        dnf install -y "$sm_tmp/pgdg-repo.rpm"
        if [ "$sm_family" = rpm ]; then dnf -qy module disable postgresql 2>/dev/null || :; fi
        if [ -z "$sm_database_file" ]; then dnf install -y postgresql19-server postgresql19
        else dnf install -y postgresql19; fi
        sm_pg_bin=/usr/pgsql-19/bin
        if [ -z "$sm_database_file" ]; then
            if [ ! -e /var/lib/pgsql/19/data/PG_VERSION ]; then
                PGSETUP_INITDB_OPTIONS='--auth-local=peer --auth-host=scram-sha-256' \
                    /usr/pgsql-19/bin/postgresql-19-setup initdb
            fi
            systemctl enable --now postgresql-19.service
        fi
        sm_pg_port=5432
        ;;
    alpine)
        if [ -z "$sm_database_file" ]; then apk add --no-cache postgresql19 postgresql19-client postgresql19-openrc
        else apk add --no-cache postgresql19-client; fi
        sm_pg_bin=/usr/bin; sm_pg_port=5432
        if [ -z "$sm_database_file" ]; then
            rc-update add postgresql default
            # OpenRC creates the version directory as root before it runs initdb
            # as postgres. The parent must be traversable by the service user.
            (umask 022; rc-service postgresql start)
        fi
        ;;
    arch)
        if [ -z "$sm_database_file" ]; then pacman -S --needed --noconfirm postgresql
        else pacman -S --needed --noconfirm postgresql-libs postgresql; fi
        sm_pg_bin=/usr/bin; sm_pg_port=5432
        if [ -z "$sm_database_file" ]; then
            if [ ! -e /var/lib/postgres/data/PG_VERSION ]; then runuser -u postgres -- initdb -D /var/lib/postgres/data --auth-local=peer --auth-host=scram-sha-256; fi
            systemctl enable --now postgresql.service
        fi
        ;;
    suse)
        if [ -z "$sm_database_file" ]; then zypper --non-interactive install postgresql19-server postgresql19
        else zypper --non-interactive install postgresql19; fi
        sm_pg_bin=/usr/lib/postgresql19/bin; sm_pg_port=5432
        if [ -z "$sm_database_file" ]; then systemctl enable --now postgresql.service; fi
        ;;
esac
[ -x "$sm_pg_bin/psql" ] || fail 'PostgreSQL 19 client is unavailable in the configured repositories'
"$sm_pg_bin/psql" --version | python3 -I -c 'import re,sys; assert re.search(r"\b19\.",sys.stdin.read()),"PostgreSQL 19 is required"'

# A failed download during an apk transaction can leave Rspamd in /etc/apk/world
# and force the next install to retry it even with --without-rspamd. Check local
# mirrors separately because apk only pre-downloads network packages.
install_alpine_rspamd() {
    mkdir "$sm_tmp/apk" || return 1
    apk fetch --cache-dir "$sm_tmp/apk" --simulate --recursive --url rspamd rspamd-openrc > "$sm_tmp/rspamd.urls" || return 1
    while IFS= read -r sm_source; do
        case "$sm_source" in
            /*|file:///*) [ -r "${sm_source#file://}" ] || return 1 ;;
        esac
    done < "$sm_tmp/rspamd.urls"
    apk add --cache-dir "$sm_tmp/apk" --cache-predownload rspamd rspamd-openrc
}

# Use distribution packages only. Never replace an existing scanner's files.
if [ "$sm_rspamd" = yes ]; then
    if ! command -v rspamd >/dev/null 2>&1; then
        case "$sm_family" in
            apt) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends rspamd ;;
            rpm|fedora) dnf install -y rspamd ;;
            alpine) install_alpine_rspamd ;;
            arch) pacman -S --needed --noconfirm rspamd ;;
            suse) zypper --non-interactive install rspamd ;;
        esac || fail 'Could not install Rspamd. Check your package repositories or retry with --without-rspamd.'
        [ -d /etc/rspamd/override.d ] || install -d -m 755 /etc/rspamd/override.d
        sm_worker=/etc/rspamd/override.d/worker-normal.inc
        if [ ! -e "$sm_worker" ] && [ ! -L "$sm_worker" ]; then
            printf '%s\n' 'bind_socket = "127.0.0.1:11333";' 'enabled = true;' 'count = 1;' > "$sm_worker"
            chmod 644 "$sm_worker"
        fi
        sm_rspamd_managed=yes
        rspamadm configtest
        if [ "$sm_manager" = systemd ]; then
            systemctl enable rspamd.service
            systemctl restart rspamd.service
        else
            rc-update add rspamd default
            rc-service rspamd restart
        fi
    fi
    # The service manager can report "active" while Rspamd is compiling
    # its rules. Wait before creating the database so a retry stays possible.
    printf '%s\n' 'Waiting for the local Rspamd scanner (first start can take several minutes)...'
    sm_wait_end=$(($(date +%s) + 600))
    until curl -fs --noproxy '*' --connect-timeout 2 --max-time 4 \
        http://127.0.0.1:11333/ping >/dev/null; do
        [ "$(date +%s)" -lt "$sm_wait_end" ] || fail 'Rspamd did not become ready on 127.0.0.1:11333. Check its service log or retry with --without-rspamd.'
        if [ "$sm_manager" = systemd ] && systemctl is-failed --quiet rspamd.service; then
            fail 'Rspamd failed to start. Check its service log or retry with --without-rspamd.'
        fi
        sleep 2
    done
fi

if ! id solidmailer >/dev/null 2>&1; then
    if [ "$sm_family" = alpine ]; then addgroup -S solidmailer; adduser -S -D -H -h /var/lib/solidmailer -s /sbin/nologin -G solidmailer solidmailer
    else useradd --system --user-group --home-dir /var/lib/solidmailer --no-create-home --shell /usr/sbin/nologin solidmailer; fi
fi
python3 -I - <<'PY'
import pwd,grp
user=pwd.getpwnam("solidmailer"); group=grp.getgrnam("solidmailer")
assert 0<user.pw_uid<1000 and user.pw_dir=="/var/lib/solidmailer" and user.pw_shell in ("/sbin/nologin","/usr/sbin/nologin"),"Existing solidmailer user is not a suitable private service account"
assert user.pw_gid==group.gr_gid and set(group.gr_mem)<={"solidmailer"},"The solidmailer group must be private"
PY

# Fresh installations get a local, least-privilege scanner. Do not edit an
# existing scanner or assume a TCP port is safe. Probe as the mail account.
sm_av_managed=no
if [ "$sm_clamav" = yes ]; then
    sm_av_conf=/etc/solidmailer-clamav
    sm_av_db=/var/lib/clamav
    sm_av_group=clamav
    sm_av_error='ClamAV needs current signatures and a working local socket. Check FreshClam and clamd or retry with --without-clamav.'
    if { ! command -v clamd >/dev/null 2>&1 && ! command -v freshclam >/dev/null 2>&1; } ||
       [ -f "$sm_av_conf/managed" ]; then
        sm_av_managed=yes
        if [ ! -f "$sm_av_conf/managed" ]; then
            for sm_path in "$sm_av_conf" /etc/clamav/clamd.conf /etc/clamd.conf /run/clamav/clamd.ctl; do
                if [ -e "$sm_path" ] || [ -L "$sm_path" ]; then fail "Existing ClamAV state at $sm_path needs manual review. Use --without-clamav to leave it untouched."; fi
            done
            install -d -m 755 "$sm_av_conf"
            install -m 644 /dev/null "$sm_av_conf/managed"
        fi
        case "$sm_family" in
            apt) DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends clamav-daemon clamav-freshclam ;;
            rpm|fedora) dnf install -y clamd clamav-freshclam ;;
            alpine) apk add --no-cache clamav-daemon freshclam ;;
            arch) pacman -S --needed --noconfirm clamav ;;
            suse) zypper --non-interactive install clamav ;;
        esac || fail 'Could not install ClamAV. Check the package repositories or retry with --without-clamav.'
        sm_clamd=$(command -v clamd) || fail "$sm_av_error"
        sm_fresh=$(command -v freshclam) || fail "$sm_av_error"
        cat > "$sm_av_conf/scanning" <<'OPTIONS'
LocalSocket /run/clamav/clamd.ctl
LocalSocketMode 660
FixStaleSocket yes
ScanMail yes
ScanArchive yes
ScanPDF yes
ScanOLE2 yes
AlertEncrypted yes
AlertOLE2Macros yes
AlertExceedsMax yes
HeuristicScanPrecedence no
StreamMaxLength 100M
MaxFileSize 100M
MaxScanSize 200M
MaxThreads 3
ConcurrentDatabaseReload no
SelfCheck 300
OPTIONS
        chmod 644 "$sm_av_conf/scanning"
        if [ "$sm_family:$sm_manager" = apt:systemd ]; then
            # Keep vendor AppArmor profiles, socket activation and signed database updater.
            sm_av_updater=clamav-freshclam
            systemctl stop clamav-daemon.service clamav-daemon.socket
            install -d -m 755 /etc/systemd/system/clamav-daemon.socket.d
            printf '[Socket]\nSocketMode=0660\n' > /etc/systemd/system/clamav-daemon.socket.d/solidmailer.conf
            python3 -I - "$sm_av_conf/scanning" <<'PY'
from pathlib import Path
import sys
conf=Path("/etc/clamav/clamd.conf")
options=Path(sys.argv[1]).read_text()
keys={line.split()[0].lower() for line in options.splitlines()}
keys.update(("tcpsocket","tcpaddr","alertencryptedarchive","alertencrypteddoc","archiveblockencrypted","ole2blockmacros"))
existing=conf.read_text().splitlines()
# Some Ubuntu packages disable VERSION by default. Only enable metadata
# on this newly managed, group-restricted socket and only when supported.
if any(line.split() and line.split()[0].lower()=="enableversioncommand" for line in existing):
    keys.add("enableversioncommand")
    options+="EnableVersionCommand yes\n"
lines=[line for line in existing if not line.split() or line.split()[0].lower() not in keys]
conf.write_text("\n".join(lines)+"\n"+options)
PY
            systemctl daemon-reload
            systemctl enable --now clamav-freshclam.service
        else
            # Package service names and sample configs differ across distributions.
            # Use explicit paths, a private database and unprivileged portable units.
            sm_av_updater=solidmailer-freshclam
            sm_av_db=/var/lib/solidmailer-clamav
            if ! id clamav >/dev/null 2>&1; then
                if [ "$sm_family" = alpine ]; then
                    adduser -S -D -H -h "$sm_av_db" -s /sbin/nologin clamav
                else
                    useradd --system --user-group --home-dir "$sm_av_db" --no-create-home --shell /usr/sbin/nologin clamav
                fi
            fi
            sm_av_group=$(id -gn clamav)
            [ "$sm_av_group" = clamav ] || fail 'A private clamav group is required'
            install -d -m 750 -o clamav -g clamav "$sm_av_db"
            { cat "$sm_av_conf/scanning"; printf 'DatabaseDirectory %s\nLocalSocketGroup clamav\n' "$sm_av_db"; } > "$sm_av_conf/clamd.conf"
            printf 'DatabaseDirectory %s\nDatabaseMirror database.clamav.net\nChecks 12\nNotifyClamd %s/clamd.conf\n' "$sm_av_db" "$sm_av_conf" > "$sm_av_conf/freshclam.conf"
            chmod 644 "$sm_av_conf/"*.conf
            for sm_program in freshclam clamd; do
                if [ "$sm_program" = freshclam ]; then
                    sm_exe=$sm_fresh; sm_args='--daemon --foreground=true'; sm_runtime=
                else
                    sm_exe=$sm_clamd; sm_args=--foreground=true; sm_runtime='RuntimeDirectory=clamav'
                fi
                if [ "$sm_manager" = systemd ]; then
                    sm_unit=/etc/systemd/system/solidmailer-$sm_program.service
                    cat > "$sm_unit" <<UNIT
[Unit]
Description=solidMailer local $sm_program
After=network-online.target
Wants=network-online.target
[Service]
User=clamav
Group=clamav
UMask=0027
$sm_runtime
ExecStart=$sm_exe $sm_args --config-file=$sm_av_conf/$sm_program.conf
Restart=on-failure
RestartSec=30
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
[Install]
WantedBy=multi-user.target
UNIT
                    chmod 644 "$sm_unit"
                else
                    sm_unit=/etc/init.d/solidmailer-$sm_program
                    cat > "$sm_unit" <<RC
#!/sbin/openrc-run
command="$sm_exe"
command_args="$sm_args --config-file=$sm_av_conf/$sm_program.conf"
command_user="clamav:clamav"
command_background=true
pidfile="/run/solidmailer-$sm_program.pid"
depend() { need net; }
start_pre() { checkpath -d -o clamav:clamav -m 0750 /run/clamav; }
RC
                    chmod 755 "$sm_unit"
                    rc-update add "solidmailer-$sm_program" default
                fi
            done
            if [ "$sm_manager" = systemd ]; then
                systemctl daemon-reload
                systemctl enable --now solidmailer-freshclam.service
            else
                rc-service solidmailer-freshclam status >/dev/null 2>&1 || rc-service solidmailer-freshclam start
            fi
        fi
        printf '%s\n' 'Waiting for FreshClam to verify the antivirus databases...'
        sm_wait_end=$(($(date +%s) + 600))
        until { [ -s "$sm_av_db/main.cvd" ] || [ -s "$sm_av_db/main.cld" ]; } &&
              { [ -s "$sm_av_db/daily.cvd" ] || [ -s "$sm_av_db/daily.cld" ]; }; do
            [ "$(date +%s)" -lt "$sm_wait_end" ] || fail "$sm_av_error"
            sleep 3
        done
        if [ "$sm_family:$sm_manager" = apt:systemd ]; then
            systemctl enable --now clamav-daemon.socket clamav-daemon.service
        elif [ "$sm_manager" = systemd ]; then
            systemctl enable --now solidmailer-clamd.service
        else
            rc-service solidmailer-clamd status >/dev/null 2>&1 || rc-service solidmailer-clamd start
        fi
    else
        printf '%s\n' 'Using the existing ClamAV installation. Its signature updates and configuration remain operator-managed.'
        [ -S /run/clamav/clamd.ctl ] || fail "$sm_av_error"
    fi
    if [ "$sm_av_managed" = yes ]; then
        if [ "$sm_family" = alpine ]; then
            id -nG solidmailer | tr ' ' '\n' | grep -qx "$sm_av_group" || addgroup solidmailer "$sm_av_group"
        else usermod -a -G "$sm_av_group" solidmailer; fi
    fi
    printf '%s\n' 'Checking ClamAV as the solidmailer service account (first load can take up to 10 minutes)...'
    python3 -I - <<'PY' || fail "$sm_av_error"
import os,pwd,socket,time
user=pwd.getpwnam("solidmailer")
os.initgroups(user.pw_name,user.pw_gid)
os.setgid(user.pw_gid)
os.setuid(user.pw_uid)
# The socket may already exist while clamd is still loading signatures.
# Keep the same first-start allowance as the signature download and Rspamd.
def command(payload):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(10)
        s.connect("/run/clamav/clamd.ctl")
        s.sendall(payload)
        with s.makefile("rb") as f:
            reply=bytearray()
            while len(reply)<4096:
                byte=f.read(1)
                if not byte:
                    break
                reply.extend(byte)
                if byte==b"\0":
                    break
            return bytes(reply)
deadline=time.monotonic()+600
while True:
    try:
        if command(b"zINSTREAM\0\x00\x00\x00\x04test\x00\x00\x00\x00")==b"stream: OK\0":
            info=command(b"zVERSION\0")
            if info==b"COMMAND UNAVAILABLE\0":
                print("ClamAV version reporting disabled. Scans will run without caching.")
                break
            parts=info[:-1].split(b"/")
            if (info.startswith(b"ClamAV ") and len(info)<=256 and info.endswith(b"\0")
                    and all(c>=32 and c!=127 for c in info[:-1])
                    and len(parts)>1 and parts[1].isdigit() and 0<int(parts[1])<2**64):
                break
            raise SystemExit("ClamAV reported an invalid database version. Check clamd and FreshClam.")
    except PermissionError:
        raise SystemExit("Grant solidmailer access to /run/clamav/clamd.ctl")
    except OSError:
        pass
    if time.monotonic()>deadline:
        raise SystemExit(1)
    time.sleep(2)
PY
fi

if [ -n "$sm_database_file" ]; then
    sm_database_url=$(python3 -I - "$sm_database_file" <<'PY'
import os,stat,sys,urllib.parse
p=sys.argv[1]; s=os.lstat(p); assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_mode&0o077==0,"Database URL file must be a private regular file owned by root"
v=open(p).read().strip(); u=urllib.parse.urlparse(v); assert u.scheme in ("postgres","postgresql") and "\n" not in v and "\r" not in v
print(v)
PY
)
else
    sm_database_password=$(openssl rand -hex 32)
    as_postgres() { if command -v runuser >/dev/null; then runuser -u postgres -- "$@"; else su-exec postgres "$@"; fi; }
    # Password is freshly generated hexadecimal, passed on stdin and never in argv.
    as_postgres "$sm_pg_bin/psql" -X -p "$sm_pg_port" -v ON_ERROR_STOP=1 > "$sm_tmp/database-provision.log" <<SQL
SET password_encryption='scram-sha-256';
CREATE ROLE solidmailer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '$sm_database_password';
CREATE DATABASE solidmailer OWNER solidmailer;
SQL
    sm_database_url="postgresql://solidmailer:$sm_database_password@127.0.0.1:$sm_pg_port/solidmailer?sslmode=disable"
fi
sm_pg_version=$(SM_DATABASE_URL="$sm_database_url" python3 -I - "$sm_pg_bin/psql" <<'PY'
import os,subprocess,sys,urllib.parse
u=urllib.parse.urlparse(os.environ["SM_DATABASE_URL"])
env={k:v for k,v in os.environ.items() if not k.startswith("PG") and k!="SM_DATABASE_URL"}
env.update(PGHOST=u.hostname or "localhost",PGPORT=str(u.port or 5432),PGUSER=urllib.parse.unquote(u.username or ""),PGPASSWORD=urllib.parse.unquote(u.password or ""),PGDATABASE=urllib.parse.unquote(u.path.lstrip("/")),PGPASSFILE="/dev/null",PGCONNECT_TIMEOUT="15",PGSSLMODE="prefer")
names={"host":"PGHOST","port":"PGPORT","sslmode":"PGSSLMODE","sslrootcert":"PGSSLROOTCERT","sslcert":"PGSSLCERT","sslkey":"PGSSLKEY","options":"PGOPTIONS"}
for key,value in urllib.parse.parse_qsl(u.query):
    if key in names: env[names[key]]=value
r=subprocess.run([sys.argv[1],"-XAt","--no-password","-v","ON_ERROR_STOP=1","-c","SHOW server_version_num"],env=env,capture_output=True,text=True,timeout=25)
if r.returncode: raise SystemExit("Cannot connect to PostgreSQL using the configured database URL")
print(r.stdout.strip())
PY
)
case "$sm_pg_version" in 19[0-9][0-9][0-9][0-9]) : ;; *) fail 'The selected database must run PostgreSQL 19';; esac

install -d -o root -g solidmailer -m 750 /etc/solidmailer
install -d -o solidmailer -g solidmailer -m 700 /var/lib/solidmailer
# The UI can request one fixed operation. No command, arguments, or privileged
# PID are read from the application or from the request file.
if [ "$sm_av_managed" = yes ]; then
    if [ "$sm_manager" = systemd ]; then
        cat >/etc/systemd/system/solidmailer-signatures.service <<UNIT
[Unit]
Description=Wake FreshClam for a requested signature check
ConditionPathExists=/var/lib/solidmailer/.freshclam-request
[Service]
Type=oneshot
ExecStart=/bin/rm -f /var/lib/solidmailer/.freshclam-request
ExecStart=/usr/bin/systemctl kill --signal=USR1 --kill-who=main $sm_av_updater.service
UNIT
        cat >/etc/systemd/system/solidmailer-signatures.timer <<'UNIT'
[Unit]
Description=Check for a solidMailer signature update request
[Timer]
OnCalendar=*-*-* *:*:00
AccuracySec=10s
[Install]
WantedBy=timers.target
UNIT
        chmod 644 /etc/systemd/system/solidmailer-signatures.*
        systemctl daemon-reload
        systemctl enable --now solidmailer-signatures.timer
    else
        sm_av_cron=/etc/periodic/15min
        if [ ! -d "$sm_av_cron" ]; then sm_av_cron=/etc/cron.hourly; install -d -m 755 "$sm_av_cron"; fi
        cat > "$sm_av_cron/solidmailer-signatures" <<'JOB'
#!/bin/sh
set -eu
request=/var/lib/solidmailer/.freshclam-request
[ -f "$request" ] || exit 0
rm -f -- "$request"
start-stop-daemon --signal USR1 --pidfile /run/solidmailer-freshclam.pid --exec /usr/bin/freshclam
JOB
        chmod 755 "$sm_av_cron/solidmailer-signatures"
    fi
    install -m 644 /dev/null /etc/solidmailer/clamav-managed
fi

mv -- "$sm_stage" "$sm_root/releases/v$sm_version"
sm_stage=
set -- init
if [ -z "$sm_database_file" ] && "$sm_root/releases/v$sm_version/solidmailer" init --help | grep -q -- '--storage-volume'; then
    # Monitor the actual filesystems without granting access to PGDATA.
    sm_pg_data=$(as_postgres "$sm_pg_bin/psql" -XAt -p "$sm_pg_port" -c 'SHOW data_directory')
    python3 -I - "$sm_pg_data" > "$sm_tmp/storage-mounts" <<'PY'
import os,pathlib,sys
data=pathlib.Path(sys.argv[1])
mounts=set()
for target in [data,data/'pg_wal',*(data/'pg_tblspc').iterdir()]:
    p=target.resolve(strict=True)
    while not os.path.ismount(p):
        p=p.parent
    if '\n' in str(p):
        raise SystemExit("Invalid PostgreSQL mount")
    mounts.add(str(p))
print(*sorted(mounts),sep='\n')
PY
    while IFS= read -r sm_mount; do set -- "$@" --storage-volume "$sm_mount"; done < "$sm_tmp/storage-mounts"
fi
if [ "$sm_rspamd" = no ]; then set -- "$@" --without-rspamd; fi
if [ "$sm_clamav" = no ]; then set -- "$@" --without-clamav; fi
SOLIDMAILER_DATABASE_URL="$sm_database_url" "$sm_root/releases/v$sm_version/solidmailer" "$@"
chown root:solidmailer /etc/solidmailer/config.toml
chmod 640 /etc/solidmailer/config.toml
unset sm_database_url sm_database_password
python3 -I - "$sm_root" "$sm_version" <<'PY'
import os,pathlib,sys
p=pathlib.Path(sys.argv[1]); temporary=p/".current-install"
os.symlink(f"releases/v{sys.argv[2]}",temporary); os.replace(temporary,p/"current")
fd=os.open(p,os.O_RDONLY); os.fsync(fd); os.close(fd)
PY
install -d -m 755 /usr/local/bin
ln -s /opt/solidmailer/current/solidmailer /usr/local/bin/solidmailer
# pg_dump must be the same major version as the database for CLI backups/updates.
if [ "$sm_pg_bin" != /usr/bin ]; then ln -s "$sm_pg_bin/pg_dump" "$sm_root/pg_dump"; ln -s "$sm_pg_bin/pg_restore" "$sm_root/pg_restore"; fi
if [ "$sm_manager" = systemd ]; then
    cat > /etc/systemd/system/solidmailer.service <<'UNIT'
[Unit]
Description=solidMailer mail and collaboration server
After=network-online.target postgresql.service postgresql-19.service
Wants=network-online.target
[Service]
Type=simple
User=solidmailer
Group=solidmailer
UMask=0077
Environment=PATH=/opt/solidmailer:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=/opt/solidmailer/current/solidmailer --config /etc/solidmailer/config.toml serve
Restart=on-failure
RestartSec=5
TimeoutStopSec=35
StateDirectory=solidmailer
StateDirectoryMode=0700
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/solidmailer
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
RestrictRealtime=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
LimitNOFILE=65536
[Install]
WantedBy=multi-user.target
UNIT
    chmod 644 /etc/systemd/system/solidmailer.service
    systemctl daemon-reload
    systemctl enable solidmailer.service
    if [ "$sm_start" = yes ]; then systemctl start solidmailer.service; fi
else
    cat > /etc/init.d/solidmailer <<'RC'
#!/sbin/openrc-run
name="solidMailer"
description="solidMailer mail and collaboration server"
command="/opt/solidmailer/current/solidmailer"
command_args="--config /etc/solidmailer/config.toml serve"
command_user="solidmailer:solidmailer"
command_background=true
pidfile="/run/solidmailer.pid"
output_log="/var/log/solidmailer/server.log"
error_log="/var/log/solidmailer/server.log"
depend() { need net; after postgresql; }
start_pre() {
    # OpenRC opens the output after switching to the service account.
    # Keep the directory root-owned and allow writes only to the log file.
    checkpath -d -o root:solidmailer -m 0750 /var/log/solidmailer || return 1
    checkpath -f -o solidmailer:solidmailer -m 0600 "$output_log"
}
RC
    chmod 755 /etc/init.d/solidmailer
    install -d -o root -g root -m 755 /etc/logrotate.d
    cat > /etc/logrotate.d/solidmailer <<'ROTATE'
/var/log/solidmailer/server.log {
    size 4M
    rotate 3
    nodateext
    maxage 14
    compress
    missingok
    notifempty
    copytruncate
    su root root
}
ROTATE
    chmod 644 /etc/logrotate.d/solidmailer
    if [ -d /etc/periodic/hourly ]; then sm_log_cron=/etc/periodic/hourly
    else sm_log_cron=/etc/cron.hourly; install -d -o root -g root -m 755 "$sm_log_cron"; fi
    cat > "$sm_log_cron/solidmailer-logrotate" <<'ROTATE_JOB'
#!/bin/sh
exec /usr/sbin/logrotate /etc/logrotate.d/solidmailer
ROTATE_JOB
    chmod 755 "$sm_log_cron/solidmailer-logrotate"
    for sm_cron_service in crond cron; do
        if rc-service --exists "$sm_cron_service"; then
            rc-update add "$sm_cron_service" default
            if [ "$sm_start" = yes ]; then
                rc-service "$sm_cron_service" status >/dev/null 2>&1 || rc-service "$sm_cron_service" start
            fi
            break
        fi
    done
    setcap cap_net_bind_service=ep "$sm_root/releases/v$sm_version/solidmailer"
    rc-update add solidmailer default
    if [ "$sm_start" = yes ]; then rc-service solidmailer start; fi
fi

if [ "$sm_start" = yes ]; then
    sm_attempt=0
    until curl --fail --silent --max-time 2 http://127.0.0.1:8080/healthz >/dev/null; do
        sm_attempt=$((sm_attempt+1)); [ "$sm_attempt" -lt 30 ] || fail 'Service did not become healthy; inspect its service log'
        sleep 1
    done
fi
# Only locally provisioned services may be upgraded from the panel.
set -- update --components --setup
if [ "$sm_av_managed" = yes ]; then set -- "$@" --manage clamav; fi
if [ "$sm_rspamd_managed" = yes ]; then set -- "$@" --manage rspamd; fi
if [ -z "$sm_database_file" ]; then set -- "$@" --manage postgresql; fi
/usr/local/bin/solidmailer "$@"
printf '\nsolidMailer %s installed.\n' "$sm_version"
if [ "$sm_start" = yes ]; then
    sm_address=$(python3 -I - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
    try:
        probe.connect(("192.0.2.1",9))
        print(probe.getsockname()[0])
    except OSError:
        print("YOUR_VPS_IP")
PY
)
    printf 'First-run setup: https://%s:8443/setup\n' "$sm_address"
    printf 'Administration: https://%s:8443/admin/\n' "$sm_address"
    printf 'Webmail: https://%s:8443/\n' "$sm_address"
    printf 'Allow inbound TCP 8443 in your VPS and provider firewalls.\n'
    printf 'Initial HTTPS certificate fingerprint (compare before entering the token):\n'
    openssl x509 -in /var/lib/solidmailer/tls/current/certificate.pem -noout -sha256 -fingerprint
    printf 'One-time setup token (also available with solidmailer setup-token):\n'
    /usr/local/bin/solidmailer setup-token
else printf 'Start the solidmailer service, then run: solidmailer setup-token\n'; fi
printf 'Required TCP ports: 25, 80, 110, 143, 443, 465, 587, 993, 995, 8443.\n'
printf 'After setup: solidmailer doctor\nFuture updates: solidmailer update\n'
