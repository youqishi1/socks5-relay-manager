#!/usr/bin/env bash
# Install a complete verified release or a local checkout.
set -Eeuo pipefail
trap 'echo "错误：安装步骤失败，请检查上方的软件源、网络或文件权限错误。" >&2' ERR
umask 077
CORE_COMMIT='da99424eac4092e3722f1a5b1844cfe80478f580'
CORE_SHA256='9541e866d9ce04d051b07aa7b7c23bf717c5bc5ef7a9f07963e31a139038faeb'
CORE_VERSION='0.9.9.0'
ACCESS_VERSION='1.14.2'
APP='/opt/socks5-relay-manager'
STATE='/etc/socks5-relay-manager'
LOG='/var/log/socks5-relay-manager'
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ ! -f $source_dir/scripts/install_common.sh ]]; then
    echo '错误：请使用完整安装包中的 install.sh，或运行官方 start.sh。' >&2
    exit 1
fi
# shellcheck source=scripts/install_common.sh
source "$source_dir/scripts/install_common.sh"
stage=''
old_release=''
switched=0
completed=0
if [[ ${1:-} == --local && $# == 1 ]]; then
    :
elif (( $# )); then
    echo '错误：只接受 --local（安装当前目录源码）或无参数。' >&2
    exit 1
fi
if (( EUID != 0 )); then
    echo '错误：请以 root 运行安装命令。' >&2
    exit 1
fi
if [[ -e /usr/local/bin/sb1 || -L /usr/local/bin/sb1 ]]; then
    if [[ ! -L /usr/local/bin/sb1 || $(readlink /usr/local/bin/sb1) != /usr/local/bin/socks-menu ]]; then
        echo '错误：/usr/local/bin/sb1 已被其他程序占用，拒绝覆盖。' >&2
        exit 1
    fi
fi
if [[ ! -f /etc/os-release ]]; then
    echo '错误：无法识别系统版本。' >&2
    exit 1
fi
# shellcheck disable=SC1091
source /etc/os-release
case "${ID:-}" in
    ubuntu|debian) family=deb ;;
    centos)
        [[ ${VERSION_ID%%.*} == 7 ]] || { echo '错误：CentOS 目前仅兼容 7。' >&2; exit 1; }
        family=el7 ;;
    *) echo '错误：当前支持 Ubuntu/Debian/CentOS 7。' >&2; exit 1 ;;
esac
if ! command -v systemctl >/dev/null || [[ ! -d /run/systemd/system ]]; then
    echo '错误：需要以 systemd 运行的完整主机。' >&2
    exit 1
fi
systemd_version=$(systemctl --version | awk 'NR == 1 {print $2}')
if [[ ! $systemd_version =~ ^[0-9]+$ ]] || (( systemd_version < 219 )); then
    echo '错误：需要 systemd 219 或更新版本。' >&2
    exit 1
fi
arch=$(uname -m)
case "$arch" in
    x86_64) access_arch=amd64; access_sha=a684484d7477d1437282ee411f4d131d0340aaad60a7868841ebd5d87dd8a0c6 ;;
    aarch64) access_arch=arm64; access_sha=b43a1fb1bda131c6653576741ce527eb2bdeab7c9308ca90ee8b972abb7e4a7f ;;
    armv7l) access_arch=armv7; access_sha=1e2700de1cca1b58d410abc0ead40b595aa26ebe4812e0475311228d3e688db4 ;;
    i686) access_arch=386; access_sha=041389d19756e40709516ee22fe6dcc2a9d7043439dd062ca486231bde8417cf ;;
    riscv64) access_arch=riscv64; access_sha=7ee2d238081085a4047569b5a9f296763ede3f59742786a30a2ebc8a9f611e4f ;;
    *) echo "错误：尚未支持的 CPU 架构：$arch" >&2; exit 1 ;;
esac
echo "系统：$ID ${VERSION_ID:-未知}，架构：$arch"
case "$ID:${VERSION_ID:-}" in
    ubuntu:22.04|ubuntu:24.04|debian:11|debian:12|debian:13|centos:7|centos:7.*) ;;
    *) echo '提示：此发行版不在主要支持范围，仍会检查依赖和启动结果。' ;;
esac
relay_preflight
selected_python=$(relay_python || true)
if [[ -z $selected_python ]]; then
    if [[ $family == deb ]] && { [[ $ID == debian && ${VERSION_ID%%.*} -lt 11 ]] || [[ $ID == ubuntu && ${VERSION_ID%%.*} -lt 20 ]]; }; then
        echo '错误：原生 Python 过旧的兼容安装需要 Debian 11+ 或 Ubuntu 20.04+。' >&2
        exit 1
    fi
    available=$(df -Pk /opt | awk 'NR == 2 {print $4}')
    memory_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
    if (( available < 2097152 || memory_kb < 524288 )); then
        echo '错误：首次构建独立 Python 需要至少 2 GiB 可用磁盘和 512 MiB 内存。' >&2
        exit 1
    fi
    echo '原生 Python 版本不足，将为本项目构建独立运行环境；不替换系统 Python。'
fi
if [[ $family == deb ]]; then
    export DEBIAN_FRONTEND=noninteractive
    if [[ ${SOCKS_OFFLINE:-0} != 1 ]]; then relay_apt update; fi
    deb_options=()
    [[ ${SOCKS_OFFLINE:-0} != 1 ]] || deb_options+=(--no-download)
    relay_apt install "${deb_options[@]}" -y --no-install-recommends ca-certificates curl python3 iproute2 logrotate util-linux tar gzip openssl
    if [[ -z $selected_python ]]; then
        relay_apt install "${deb_options[@]}" -y --no-install-recommends build-essential zlib1g-dev libssl-dev libffi-dev libbz2-dev liblzma-dev libreadline-dev libsqlite3-dev
    fi
else
    [[ $arch == x86_64 ]] || { echo '错误：CentOS 7 兼容版仅验证 x86_64。' >&2; exit 1; }
    echo 'CentOS 7 兼容模式：使用官方归档及 RPM 签名校验；该系统已停止安全更新。'
    install -d -m 700 "$APP" "$APP/yum-repos"
    for repo in os updates extras; do
        cat >"$APP/yum-repos/relay-$repo.repo" <<EOF
[relay-$repo]
name=CentOS 7.9.2009 official archive $repo
baseurl=https://vault.centos.org/7.9.2009/$repo/\$basearch/
enabled=1
gpgcheck=1
sslverify=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-CentOS-7
EOF
    done
    yum_args=(--setopt="reposdir=$APP/yum-repos" --disablerepo='*' --enablerepo='relay-*')
    missing_packages=()
    for package in ca-certificates curl iproute logrotate util-linux tar gzip openssl \
        gcc make perl-core zlib-devel bzip2-devel xz-devel libffi-devel readline-devel sqlite-devel; do
        rpm -q "$package" >/dev/null 2>&1 || missing_packages+=("$package")
    done
    if (( ${#missing_packages[@]} )); then
        yum "${yum_args[@]}" install -y "${missing_packages[@]}"
    fi
fi
install -d -m 700 "$APP" "$APP/releases" "$STATE" "$LOG"
exec 9>"$STATE/manager.lock"
chmod 600 "$STATE/manager.lock"
if ! flock -n 9; then
    echo '错误：其他管理或安装操作正在进行，请稍后重试。' >&2
    exit 1
fi
stage=$(mktemp -d "$APP/.install-XXXXXXXX")
refresh_domain_web() {
    # The socket remains available. Only discard the worker which imported
    # the templates and assets from the previous release.
    if [[ -f $STATE/web-domain.json ]] && systemctl is-active --quiet socks-relay-web.socket \
            && systemctl is-active --quiet socks-relay-web.service; then
        if ! systemctl stop socks-relay-web.service; then
            echo '提示：网页后台仍可能显示旧版。请执行 systemctl stop socks-relay-web.service 后刷新网页。' >&2
        fi
    fi
}
cleanup() {
    local rc=$?
    if (( completed == 0 )); then
        if (( switched )); then
            if [[ -f /etc/systemd/system/socks-access-shared.service ]]; then
                systemctl stop socks-access-shared.service || true
                systemctl disable socks-access-shared.service || true
            fi
            if [[ -n $old_release ]]; then
                ln -s "$old_release" "$APP/current.rollback"
                mv -Tf "$APP/current.rollback" "$APP/current"
            else
                rm -f -- "$APP/current"
            fi
            if [[ -f $stage/old-unit ]]; then
                install -m 644 "$stage/old-unit" /etc/systemd/system/socks-relay@.service
            else
                rm -f -- /etc/systemd/system/socks-relay@.service
            fi
            if [[ -f $stage/old-core ]]; then
                install -m 755 "$stage/old-core" "$APP/3proxy"
            else
                rm -f -- "$APP/3proxy"
            fi
            if [[ -f $stage/old-access-unit ]]; then
                install -m 644 "$stage/old-access-unit" /etc/systemd/system/socks-access@.service
            else
                rm -f -- /etc/systemd/system/socks-access@.service
            fi
            if [[ -f $stage/old-shared-unit ]]; then
                install -m 644 "$stage/old-shared-unit" /etc/systemd/system/socks-access-shared.service
            else
                rm -f -- /etc/systemd/system/socks-access-shared.service
            fi
            if [[ -f $stage/old-access-core ]]; then
                install -m 755 "$stage/old-access-core" "$APP/sing-box"
            else
                rm -f -- "$APP/sing-box"
            fi
            systemctl daemon-reload || true
            if [[ -n $old_release ]]; then
                rollback_python="$APP/python3"
                [[ -x $rollback_python ]] || rollback_python="$python"
                "$rollback_python" - "$APP/current/scripts" <<'PY' || true
import sys
sys.path.insert(0, sys.argv[1])
from manager import Manager
m = Manager()
if hasattr(m, 'restart_installed'):
    m.restart_installed()
else:
    for row in m.rows():
        m.backend.apply(row['port'], row)
PY
                refresh_domain_web
            fi
        fi
        echo '错误：安装未完成；原有中转数据已保留，已切换的程序会尝试回滚。' >&2
    fi
    # stage is an absolute directory created by mktemp under this project's APP.
    if [[ -n $stage && $stage == "$APP"/.install-* ]]; then
        rm -rf -- "$stage"
    fi
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
python=$(relay_python || true)
if [[ -z $python ]] || ! "$python" -c 'import sys,ssl; assert sys.version_info >= (3,10)' 2>/dev/null; then
    if [[ $family == deb ]]; then
        runtime="$APP/runtime-py3.12.15-system-ssl"
        python="$runtime/bin/python3.12"
        if ! "$python" -c 'import sys,ssl,fcntl,zlib,ctypes; assert sys.version_info[:3] == (3,12,15)' 2>/dev/null; then
            echo '正在构建项目独立 Python 3.12.15；首次需要数分钟，完成后更新/重装会自动复用。'
            relay_download https://www.python.org/ftp/python/3.12.15/Python-3.12.15.tgz \
                de1a241a519e0a3374fea98988d0b52c886743f9d953f23be8269cc7b59c5fab "$stage/python.tar.gz"
            mkdir "$stage/python"
            tar -xzf "$stage/python.tar.gz" --strip-components=1 -C "$stage/python"
            install -d -m 700 "$runtime" "$APP/build-logs"
            jobs=$(nproc)
            (( jobs <= 2 )) || jobs=2
            memory_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
            (( memory_kb >= 1500000 )) || jobs=1
            if ! (cd "$stage/python" && nice -n 10 ./configure --prefix="$runtime" --without-ensurepip \
                    && nice -n 10 make -j"$jobs" && nice -n 10 make install) >"$APP/build-logs/python-build.log" 2>&1; then
                tail -n 20 "$APP/build-logs/python-build.log" >&2
                echo '错误：独立 Python 构建失败，详细日志保存在项目 build-logs/python-build.log。' >&2
                exit 1
            fi
            chmod -R go-rwx "$runtime"
        fi
        "$python" -c 'import sys,ssl,fcntl,zlib,ctypes; assert sys.version_info >= (3,10); print(ssl.OPENSSL_VERSION)'
    else
        runtime="$APP/runtime-py3.12.15-ssl3.5.9"
        python="$runtime/python/bin/python3.12"
        if [[ ! -f $runtime/ready ]] || ! "$python" -c 'import sys,ssl; assert sys.version_info[:3] == (3,12,15)' 2>/dev/null; then
            echo '正在编译项目独立 Python 3.12.15 / OpenSSL 3.5.9，首次安装需要数分钟，请等待；不会替换系统 Python/OpenSSL。'
            relay_download https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz \
                603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a "$stage/openssl.tar.gz"
            relay_download https://www.python.org/ftp/python/3.12.15/Python-3.12.15.tgz \
                de1a241a519e0a3374fea98988d0b52c886743f9d953f23be8269cc7b59c5fab "$stage/python.tar.gz"
            mkdir "$stage/openssl" "$stage/python"
            tar -xzf "$stage/openssl.tar.gz" --strip-components=1 -C "$stage/openssl"
            tar -xzf "$stage/python.tar.gz" --strip-components=1 -C "$stage/python"
            install -d -m 700 "$runtime"
            jobs=$(nproc)
            (( jobs <= 2 )) || jobs=2
            memory_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
            (( memory_kb >= 1500000 )) || jobs=1
            (cd "$stage/openssl" && ./Configure linux-x86_64 --prefix="$runtime/ssl" --libdir=lib \
                --openssldir=/etc/pki/tls shared "-Wl,-rpath,$runtime/ssl/lib" && make -j"$jobs" && make install_sw)
            (cd "$stage/python" && ./configure --prefix="$runtime/python" --with-openssl="$runtime/ssl" \
                --with-openssl-rpath=auto --without-ensurepip && make -j"$jobs" && make install)
            "$python" -c 'import ssl,sys,fcntl,hashlib; assert sys.version_info[:3] == (3,12,15); print(ssl.OPENSSL_VERSION)'
            "$runtime/ssl/bin/openssl" version
            chown -R root:root "$runtime"
            chmod -R go-rwx "$runtime"
            touch "$runtime/ready"
        fi
    fi
fi
"$python" --version
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
mkdir "$stage/source"
# Explicit source allowlist: no .git, credentials, caches or local tools.
for entry in install.sh socks-menu.sh uninstall.sh VERSION scripts systemd; do
    cp -a -- "$source_dir/$entry" "$stage/source/"
done
mkdir "$stage/source/web"
cp -a -- "$source_dir"/web/{app.js,style.css,icon.png} "$stage/source/web/"
"$python" - "$stage/source" <<'PY'
import pathlib, py_compile, sys
p = pathlib.Path(sys.argv[1])
for name in ('install.sh', 'socks-menu.sh', 'uninstall.sh', 'VERSION', 'scripts/install_common.sh', 'scripts/updates.py', 'scripts/diagnostics.py', 'scripts/manager.py', 'scripts/access.py', 'scripts/certificates.py', 'scripts/webroot.py', 'scripts/client_config.py', 'scripts/platform_setup.py', 'scripts/tuic_qr.py', 'scripts/qrcodegen.py', 'systemd/socks-relay@.service', 'systemd/socks-access@.service'):
    if not (p / name).is_file() or (p / name).is_symlink():
        sys.exit('错误：管理程序源码不完整或含有不安全链接。')
for script in (p / 'scripts').glob('*.py'):
    py_compile.compile(str(script), doraise=True)
for name in ('scripts/shared_access.py', 'scripts/socks_entry.py', 'scripts/exit_dns.py', 'scripts/dns_probe.py', 'scripts/exit_location.py', 'scripts/relay_picker.py', 'systemd/socks-access-shared.service',
             'scripts/web_admin.py', 'scripts/rtc_profiles.py', 'scripts/web_views.py', 'scripts/web_assets.py', 'scripts/domain_web.py', 'scripts/web_activity.py',
             'web/style.css', 'web/app.js', 'web/icon.png'):
    if not (p / name).is_file() or (p / name).is_symlink():
        sys.exit('错误：共享入口、出口命名或网页后台文件不完整，或含有不安全链接。')
PY
# Bundle only the validated public assets, before changing services or current.
"$python" "$stage/source/scripts/web_assets.py"
bash -n "$stage/source/install.sh" "$stage/source/socks-menu.sh" "$stage/source/uninstall.sh"
if [[ -L $APP/current ]]; then
    old_release=$(readlink "$APP/current")
    cp -- /etc/systemd/system/socks-relay@.service "$stage/old-unit"
    cp -- "$APP/3proxy" "$stage/old-core"
    [[ ! -f /etc/systemd/system/socks-access@.service ]] || cp -- /etc/systemd/system/socks-access@.service "$stage/old-access-unit"
    [[ ! -f /etc/systemd/system/socks-access-shared.service ]] || cp -- /etc/systemd/system/socks-access-shared.service "$stage/old-shared-unit"
    [[ ! -f $APP/sing-box ]] || cp -- "$APP/sing-box" "$stage/old-access-core"
    "$python" - "$APP/current/scripts" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from manager import Manager
m = Manager()
m.recover()
m.backup()
PY
elif [[ -e $APP/current ]]; then
    echo '错误：项目 current 路径不是预期的版本链接，请先检查。' >&2
    exit 1
else
    for target in /etc/systemd/system/socks-relay@.service /etc/systemd/system/socks-access@.service /etc/systemd/system/socks-access-shared.service /etc/logrotate.d/socks5-relay-manager /usr/local/bin/socks-menu /usr/local/bin/socks-relay-uninstall; do
        if [[ -e $target ]]; then
            echo "错误：路径已存在，拒绝覆盖其他程序：$target" >&2
            exit 1
        fi
    done
fi
echo '正在准备加密 TCP + TUIC 核心（固定官方版本及 SHA-256 校验）...'
if [[ -x $APP/sing-box && -f $APP/access-version && $(cat "$APP/access-version") == "$ACCESS_VERSION" ]]; then
    cp -- "$APP/sing-box" "$stage/sing-box"
else
    relay_download "https://github.com/SagerNet/sing-box/releases/download/v$ACCESS_VERSION/sing-box-$ACCESS_VERSION-linux-$access_arch.tar.gz" \
        "$access_sha" "$stage/access.tar.gz"
    mkdir "$stage/access"
    tar -xzf "$stage/access.tar.gz" -C "$stage/access"
    cp -- "$stage/access/sing-box-$ACCESS_VERSION-linux-$access_arch/sing-box" "$stage/sing-box"
fi
chmod 755 "$stage/sing-box"
"$stage/sing-box" version
echo '正在准备 3proxy 核心...'
if [[ -x $APP/3proxy && -f $APP/core-version && $(cat "$APP/core-version") == "$CORE_VERSION" ]]; then
    cp -- "$APP/3proxy" "$stage/3proxy"
else
    # Only accept official Debian/Ubuntu package-index URLs, keep normal signature verification.
    package_version=''
    while IFS='|' read -r _ version origin; do
        version=${version// /}
        if [[ $origin =~ https?://([A-Za-z0-9.-]+\.)?(ubuntu.com|debian.org)/ ]] \
            && dpkg --compare-versions "$version" ge "$CORE_VERSION" \
            && dpkg --compare-versions "$version" lt 1.0; then
            package_version=$version
            break
        fi
    done < <(if [[ $family == deb ]]; then apt-cache madison 3proxy 2>/dev/null || true; fi)
    if [[ -n $package_version ]]; then
        echo '使用发行版签名软件源中的 3proxy；只提取二进制，不运行默认服务。'
        mkdir "$stage/package"
        (cd "$stage/package" && apt-get download "3proxy=$package_version")
        debs=("$stage/package/"*.deb)
        dpkg-deb -x "${debs[0]}" "$stage/package/extracted"
        package_binary=$(find "$stage/package/extracted" -type f -name 3proxy -perm /111 -print -quit)
        if [[ -n $package_binary ]] && ! ldd "$package_binary" 2>&1 | grep -q 'not found'; then
            cp -- "$package_binary" "$stage/3proxy"
        fi
    fi
    if [[ ! -f $stage/3proxy ]]; then
        echo "发行版源无合适核心，构建固定官方 LTS 源码 $CORE_VERSION（SHA-256 校验）。"
        if [[ $family == deb ]]; then
            relay_apt install "${deb_options[@]}" -y --no-install-recommends build-essential
        fi
        relay_download "https://codeload.github.com/3proxy/3proxy/tar.gz/$CORE_COMMIT" "$CORE_SHA256" "$stage/core.tar.gz"
        mkdir "$stage/core"
        tar -xzf "$stage/core.tar.gz" --strip-components=1 -C "$stage/core"
        make -C "$stage/core" -f Makefile.Linux -j"$(nproc)"
        # Never run 'make install': it would create unrelated default proxy services/config.
        cp -- "$stage/core/bin/3proxy" "$stage/3proxy"
    fi
fi
chmod 755 "$stage/3proxy"
"$python" - "$stage/source/scripts" "$stage/3proxy" <<'PY'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from manager import check_config
row = dict(port=20001, upstream_host='127.0.0.1', upstream_port=1080, upstream_user='check',
           upstream_password='check', client_user='check', client_password='check',
           sources=['127.0.0.1'], bind='0.0.0.0', enabled=True, resolved_ip='127.0.0.1')
check_config(row, Path(sys.argv[2]))
PY
version=$(cat "$stage/source/VERSION")
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo '错误：源码版本号无效。' >&2
    exit 1
fi
release="$APP/releases/$version-$(date +%s)-$$"
mkdir -m 700 "$release"
for entry in install.sh socks-menu.sh uninstall.sh VERSION scripts systemd web; do
    cp -a -- "$stage/source/$entry" "$release/"
done
# Local source trees may belong to an unprivileged login account. The service
# deliberately has no CAP_DAC_OVERRIDE, so copied 0700 directories must be root-owned.
chown -R root:root "$release"
chmod -R go-rwx "$release"
"$python" "$release/scripts/platform_setup.py" "$release/systemd" "$stage/units" "$python" "$systemd_version"
switched=1
install -m 755 "$stage/3proxy" "$APP/3proxy.new"
mv -f -- "$APP/3proxy.new" "$APP/3proxy"
install -m 755 "$stage/sing-box" "$APP/sing-box.new"
mv -f -- "$APP/sing-box.new" "$APP/sing-box"
ln -s "$release" "$APP/current.new"
mv -Tf "$APP/current.new" "$APP/current"
install -m 644 "$stage/units/socks-relay@.service" /etc/systemd/system/socks-relay@.service
install -m 644 "$stage/units/socks-access@.service" /etc/systemd/system/socks-access@.service
install -m 644 "$stage/units/socks-access-shared.service" /etc/systemd/system/socks-access-shared.service
# Explicitly recreate both standard error/access logs with private permissions.
"$python" - "$APP/current/scripts" <<'PY'
import sys, os
sys.path.insert(0, sys.argv[1])
from manager import Manager, check_config
m = Manager()
for row in m.rows():
    if row.get('lite'):
        continue
    for kind in ('service', 'relay', 'access'):
        path = m.log / (kind + '-' + str(row['port']) + '.log')
        path.touch(mode=0o600, exist_ok=True)
        os.chmod(path, 0o600)
    if row['enabled']:
        check_config(row, m.binary)
PY
systemctl daemon-reload
"$python" - "$APP/current/scripts" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from manager import Manager
m = Manager()
m.restart_installed()
PY
# Only install public entrypoints after the program has passed startup checks.
install -m 755 "$release/socks-menu.sh" /usr/local/bin/socks-menu
install -m 755 "$release/uninstall.sh" /usr/local/bin/socks-relay-uninstall
install -m 644 "$release/systemd/logrotate" /etc/logrotate.d/socks5-relay-manager
ln -s "$python" "$APP/python3.new"
mv -Tf "$APP/python3.new" "$APP/python3"
if [[ -f $STATE/domain-certificate.json ]]; then
    "$python" - "$APP/current/scripts" <<'PY'
import sys
sys.path.insert(0, sys.argv[1])
from certificates import install_timer
install_timer()
PY
fi
printf '%s\n' "$CORE_VERSION" >"$APP/core-version"
chmod 600 "$APP/core-version"
printf '%s\n' "$ACCESS_VERSION" >"$APP/access-version"
chmod 600 "$APP/access-version"
if [[ ! -L /usr/local/bin/sb1 ]]; then
    ln -s /usr/local/bin/socks-menu /usr/local/bin/sb1
fi
completed=1
refresh_domain_web
echo '安装成功！执行 sb1，选 1 选择极简、共享或独立，再粘贴完整 SOCKS5；选 16 查看连接信息。'
echo '已有旧版中转：选 19 启用双模式；选 18 导出 Clash Verge/v2rayN 客户端文件。'
echo '需要通过 MiSub 分发给小火箭/v2rayN：选 22 配置域名证书，普通 TUIC 链接即可使用系统证书验证。'
echo '未修改 SSH、防火墙、云安全组或已有 TUIC 服务。'
