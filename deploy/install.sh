#!/bin/ksh
#
# Installs or updates patchGate on OpenBSD (amd64). Runs as root.
#
# Recommended: download, read, then run:
#
#	ftp -o install.sh https://github.com/fromix-de/patchgate/releases/latest/download/install.sh
#	less install.sh
#	doas ksh install.sh
#
# Short form, without reading the script first:
#
#	ftp -o - https://github.com/fromix-de/patchgate/releases/latest/download/install.sh | doas ksh
#
# From an unpacked release bundle:
#
#	doas ksh install.sh
#
# Without a bundle next to it, the script downloads the release bundle
# (PATCHGATE_VERSION, default: the latest release), verifies its SHA256
# checksum and runs the install.sh contained in it.
#
# A new installation asks for the addresses and the administrator account.
# An existing installation is backed up to /var/backups/patchgate first;
# config.yaml and settings.yaml are kept, the changes of the configuration
# template are shown as a diff.
#
# Questions are read from the terminal. Without a terminal the defaults and
# these environment variables apply. doas clears the environment, so they
# are passed with env, for example: doas env FORCE=yes ksh install.sh
#
#	ADMIN_USER    administrator account (default: admin)
#	WEB_ADDRESS   IP address of the web interface; 0.0.0.0 = all interfaces
#	              (default: address of egress)
#	WEB_PORT      port of the web interface (default: 8443)
#	PROXY_LISTEN  proxy address ip:port (default: address of egress, port 3128)
#	SQUID_CONF_ACTION  replace | keep: write squid.conf from the template
#	              (default: replace, unless it already includes patchGate)
#	FORCE=yes     install on an OpenBSD release that is not supported

set -eu

REPOSITORY=fromix-de/patchgate
ASSET=patchgate-openbsd-amd64
# OpenBSD releases patchGate is tested on.
SUPPORTED_RELEASES="8.0"
SERVICE=patchgate
SERVICE_USER=_patchgate
SQUID_GROUP=_squid
BINARY=/usr/local/bin/patchgate
SQUID=/usr/local/sbin/squid
CONFIG_DIR=/etc/patchgate
CONFIG=${CONFIG_DIR}/config.yaml
CONFIG_EXAMPLE=${CONFIG_DIR}/config.example.yaml
SETTINGS_DIR=${CONFIG_DIR}/settings
DB_DIR=/var/db/patchgate
BACKUP_NIGHTLY_DIR=/var/db/patchgate-backups
DATABASE=${DB_DIR}/patchgate.db
WEB_CERT=${DB_DIR}/webui.crt
CONF_DIR=/etc/squid/conf.d
WHITELIST_DIR=/etc/squid/whitelists
CONF_FILE=${CONF_DIR}/patchgate.conf
SQUID_CONF=/etc/squid/squid.conf
DOAS_CONF=/etc/doas.conf
RC_SCRIPT=/etc/rc.d/patchgate
BACKUP_DIR=/var/backups/patchgate
HERE=$(cd "$(dirname "$0")" && pwd)

INTERACTIVE=no
if { : </dev/tty; } 2>/dev/null; then
	INTERACTIVE=yes
fi

fail() {
	echo "install.sh: $*" >&2
	exit 1
}

step() {
	echo "==> $*"
}

# ask <question> <default> prints the answer, or the default without a
# terminal or on an empty answer.
ask() {
	answer=""
	if [ "$INTERACTIVE" = yes ]; then
		printf '%s [%s]: ' "$1" "$2" >/dev/tty
		read -r answer </dev/tty || answer=""
	fi
	echo "${answer:-$2}"
}

# ask_valid <question> <default> <check> asks until <check> accepts the
# answer. Without a terminal an invalid value ends the installation.
ask_valid() {
	while :; do
		value=$(ask "$1" "$2")
		if problem=$("$3" "$value"); then
			echo "$value"
			return
		fi
		[ "$INTERACTIVE" = yes ] || fail "$problem"
		echo "    $problem" >/dev/tty
	done
}

# valid_port prints a message and fails unless $1 is a port number.
valid_port() {
	case "$1" in
	"" | *[!0-9]*) echo "\"$1\" is not a port" && return 1 ;;
	esac
	if [ "$1" -lt 1 ] || [ "$1" -gt 65535 ]; then
		echo "\"$1\" is not a port (1-65535)"
		return 1
	fi
}

# valid_address fails unless $1 is 0.0.0.0, :: or an address configured on
# one of the interfaces.
valid_address() {
	case "$1" in
	"" | *[!0-9A-Fa-f.:]*) echo "\"$1\" is not an IP address" && return 1 ;;
	0.0.0.0 | ::) return 0 ;;
	esac
	if ! ifconfig | grep -Eq "inet6? $1( |%)"; then
		echo "$1 is not configured on any interface"
		return 1
	fi
}

# valid_web_port fails if $1 is not a port or something listens on it.
valid_web_port() {
	valid_port "$1" || return 1
	if netstat -an -p tcp | awk -v port=".$1" '
		$NF == "LISTEN" && substr($4, length($4) - length(port) + 1) == port { found = 1 }
		END { exit !found }'; then
		echo "port $1 is already in use"
		return 1
	fi
}

# valid_listen fails unless $1 is a port (all interfaces) or ip:port with a
# configured address.
valid_listen() {
	case "$1" in
	\[*\]:*) address=${1%\]:*} address=${address#\[} ;;
	*:*) address=${1%:*} ;;
	*) valid_port "$1" && return 0 || return 1 ;;
	esac
	valid_address "$address" || return 1
	valid_port "${1##*:}"
}

# web_listen_value <address> <port> prints the listen value of the web
# interface: the port alone for all interfaces, otherwise ip:port.
web_listen_value() {
	case "$1" in
	0.0.0.0 | ::) echo "$2" ;;
	*:*) echo "[$1]:$2" ;;
	*) echo "$1:$2" ;;
	esac
}

egress_address() {
	ifconfig egress 2>/dev/null | awk '$1 == "inet" { print $2; exit }'
}

# check_platform stops on other systems, architectures and OpenBSD releases
# patchGate is not tested on, unless FORCE=yes.
check_platform() {
	[ "$(uname -s)" = OpenBSD ] || fail "this installer supports OpenBSD only"
	[ "$(uname -m)" = amd64 ] || fail "patchGate is built for amd64 only, not $(uname -m)"
	release=$(uname -r)
	for supported in $SUPPORTED_RELEASES; do
		[ "$release" = "$supported" ] && return
	done
	if [ "${FORCE:-no}" = yes ]; then
		echo "warning: OpenBSD $release is not supported (supported: $SUPPORTED_RELEASES); FORCE=yes given" >&2
		return
	fi
	fail "OpenBSD $release is not supported (supported: $SUPPORTED_RELEASES); FORCE=yes installs anyway"
}

# download fetches the release bundle, verifies it and runs its installer.
download() {
	version=${PATCHGATE_VERSION:-latest}
	if [ "$version" = latest ]; then
		base=https://github.com/$REPOSITORY/releases/latest/download
	else
		base=https://github.com/$REPOSITORY/releases/download/v$version
	fi
	work=$(mktemp -d /tmp/patchgate.XXXXXXXXXX)
	trap 'rm -rf "$work"' EXIT
	step "downloading $ASSET ($version)"
	ftp -V -o "$work/$ASSET.tar.gz" "$base/$ASSET.tar.gz"
	ftp -V -o "$work/$ASSET.tar.gz.sha256" "$base/$ASSET.tar.gz.sha256"
	(cd "$work" && sha256 -q -C "$ASSET.tar.gz.sha256" "$ASSET.tar.gz") ||
		fail "checksum of $ASSET.tar.gz does not match"
	tar -xzf "$work/$ASSET.tar.gz" -C "$work"
	ksh "$work/$ASSET/install.sh"
}

install_requirements() {
	if [ ! -x "$SQUID" ]; then
		step "package squid"
		pkg_add -I squid-- || fail "pkg_add squid failed"
	fi
	id "$SQUID_GROUP" >/dev/null 2>&1 || fail "user $SQUID_GROUP not found; is squid installed?"
}

# backup_existing stops patchGate and saves its configuration, database and
# the files the installer changes, so an update can be undone.
backup_existing() {
	step "backup of the existing installation"
	if [ -f "$RC_SCRIPT" ] && rcctl check "$SERVICE" >/dev/null 2>&1; then
		rcctl stop "$SERVICE"
	fi
	install -d -o root -g wheel -m 0700 "$BACKUP_DIR"
	BACKUP=$BACKUP_DIR/patchgate-$(date +%Y%m%d-%H%M%S).tgz
	set --
	for path in "$CONFIG_DIR" "$DB_DIR" "$SQUID_CONF" "$CONF_FILE" "$DOAS_CONF" "$RC_SCRIPT" "$BINARY"; do
		[ -e "$path" ] && set -- "$@" "${path#/}"
	done
	(umask 077 && tar -czf "$BACKUP" -C / "$@")
	echo "    $BACKUP"
}

install_files() {
	step "service user $SERVICE_USER"
	if ! id "$SERVICE_USER" >/dev/null 2>&1; then
		useradd -s /sbin/nologin -d /var/empty -L daemon -c "patchGate" -g =uid "$SERVICE_USER"
	fi
	# Read access to the Squid access log via the squid group.
	usermod -G "$SQUID_GROUP" "$SERVICE_USER"

	step "binary"
	install -o root -g bin -m 0555 "$HERE/patchgate" "$BINARY"

	step "directories"
	install -d -o root -g "$SERVICE_USER" -m 0750 "$CONFIG_DIR"
	# settings.yaml is written by the web interface (atomic rename), so the
	# service needs a directory of its own; config.yaml stays root-owned.
	install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$SETTINGS_DIR"
	install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0750 "$DB_DIR"
	install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0700 "$BACKUP_NIGHTLY_DIR"
	install -d -o "$SERVICE_USER" -g "$SQUID_GROUP" -m 0755 "$CONF_DIR"
	install -d -o "$SERVICE_USER" -g "$SQUID_GROUP" -m 0755 "$WHITELIST_DIR"
	if [ ! -f "$CONF_FILE" ]; then
		install -o "$SERVICE_USER" -g "$SQUID_GROUP" -m 0644 /dev/null "$CONF_FILE"
	fi

	step "rc.d script"
	install -o root -g bin -m 0555 "$HERE/rc.d/patchgate" "$RC_SCRIPT"
}

# install_config_example places the configuration template next to
# config.yaml. On an update it shows what changed in the template since the
# installed version; config.yaml itself is never overwritten.
install_config_example() {
	if [ "$EXISTING" = yes ]; then
		if [ ! -f "$CONFIG_EXAMPLE" ]; then
			echo "    new options are documented in $CONFIG_EXAMPLE"
		elif cmp -s "$CONFIG_EXAMPLE" "$HERE/config.example.yaml"; then
			echo "    configuration template unchanged"
		else
			echo "    changes of the configuration template (config.yaml is kept):"
			diff -u "$CONFIG_EXAMPLE" "$HERE/config.example.yaml" | sed 's/^/      /' || true
		fi
	fi
	install -o root -g "$SERVICE_USER" -m 0640 "$HERE/config.example.yaml" "$CONFIG_EXAMPLE"
}

# write_config creates config.yaml with the addresses of the web interface
# and the proxy. An existing file is kept.
write_config() {
	step "configuration"
	install_config_example
	if [ -f "$CONFIG" ]; then
		echo "    $CONFIG exists, left unchanged"
		"$BINARY" -config "$CONFIG" -check-config
		return
	fi
	address=$(egress_address)
	web_address=$(ask_valid "Web interface: IP address (0.0.0.0 = all interfaces, 127.0.0.1 = local only)" \
		"${WEB_ADDRESS:-${address:-0.0.0.0}}" valid_address)
	web_port=$(ask_valid "Web interface: port" "${WEB_PORT:-8443}" valid_web_port)
	web_listen=$(web_listen_value "$web_address" "$web_port")
	proxy_listen=$(ask_valid "Proxy address for the clients (ip:port, or port for all interfaces)" \
		"${PROXY_LISTEN:-${address:+$address:}3128}" valid_listen)
	install -o root -g "$SERVICE_USER" -m 0640 "$HERE/config.example.yaml" "$CONFIG"
	sed -i -e "s|^  listen: \"8443\"|  listen: \"$web_listen\"|" \
		-e "s|^  listen: \"3128\"|  listen: \"$proxy_listen\"|" "$CONFIG"
	"$BINARY" -config "$CONFIG" -check-config || fail "$CONFIG is not valid; correct it and run install.sh again"
}

write_doas_rules() {
	step "doas rules"
	for action in parse reconfigure; do
		add_doas_rule "permit nopass $SERVICE_USER as root cmd $SQUID args -k $action"
	done
	# Certificate helper: patchGate runs itself as root with fixed arguments
	# to read, create and install the TLS certificate. The key never becomes
	# readable for $SERVICE_USER.
	for action in status csr install discard ca restart; do
		add_doas_rule "permit nopass $SERVICE_USER as root cmd $BINARY args -config $CONFIG tls $action"
	done
	chmod 0600 "$DOAS_CONF"
	doas -C "$DOAS_CONF" || fail "$DOAS_CONF has syntax errors"
}

add_doas_rule() {
	if ! grep -qxF "$1" "$DOAS_CONF" 2>/dev/null; then
		echo "    adding: $1"
		echo "$1" >>"$DOAS_CONF"
	fi
}

# write_squid_conf replaces squid.conf with the template, unless it already
# includes the patchGate rules or the answer is "keep".
write_squid_conf() {
	step "squid.conf"
	if [ -f "$SQUID_CONF" ] && grep -q "^include $CONF_DIR/" "$SQUID_CONF"; then
		echo "    includes patchGate already, left unchanged"
		comment_port_directives
		return
	fi
	choice=$(ask "Replace $SQUID_CONF with the patchGate template (replace/keep)" "${SQUID_CONF_ACTION:-replace}")
	case "$choice" in
	replace)
		if [ -f "$SQUID_CONF" ]; then
			cp -p "$SQUID_CONF" "$SQUID_CONF.bak"
			echo "    backup: $SQUID_CONF.bak"
		fi
		install -o root -g "$SQUID_GROUP" -m 0640 "$HERE/squid.conf.example" "$SQUID_CONF"
		;;
	keep)
		comment_port_directives
		SQUID_CONF_HINT=yes
		;;
	*) fail "answer replace or keep" ;;
	esac
}

# comment_port_directives comments out the proxy port and TLS directives in
# squid.conf. patchGate writes them into its include file; the same lines
# in squid.conf would open a second port.
comment_port_directives() {
	pattern='^[[:space:]]*(http_port|https_port|sslcrtd_program|sslcrtd_children|tls_outgoing_options)([[:space:]]|$)'
	if [ -f "$SQUID_CONF" ] && grep -Eq "$pattern" "$SQUID_CONF"; then
		cp -p "$SQUID_CONF" "$SQUID_CONF.bak"
		awk -v pattern="$pattern" '
			continued || $0 ~ pattern {
				print "# patchGate: " $0
				continued = ($0 ~ /\\$/)
				next
			}
			{ print }
		' "$SQUID_CONF.bak" >"$SQUID_CONF"
		echo "    port directives commented out, backup: $SQUID_CONF.bak"
	fi
}

# create_admin creates the administrator account of a new installation. The
# password is asked twice; a mismatch or a too short password asks again.
create_admin() {
	step "administrator account"
	if [ -f "$DATABASE" ]; then
		echo "    database exists, no account created"
		return
	fi
	if [ "$INTERACTIVE" != yes ]; then
		ADMIN_HINT=yes
		echo "    no terminal, no account created"
		return
	fi
	admin=$(ask "Administrator account" "${ADMIN_USER:-admin}")
	attempt=1
	until "$BINARY" -config "$CONFIG" -create-user "$admin" -role admin </dev/tty; do
		[ "$attempt" -lt 3 ] || fail "administrator account not created"
		attempt=$((attempt + 1))
	done
	chown "$SERVICE_USER:$SERVICE_USER" "$DATABASE"*
	chmod 0640 "$DATABASE"*
}

# start_services enables Squid and patchGate. patchGate writes the proxy
# port at its first start and restarts Squid with it.
start_services() {
	step "services"
	rcctl enable squid "$SERVICE"
	if rcctl check "$SERVICE" >/dev/null 2>&1; then
		rcctl restart "$SERVICE"
	else
		rcctl start "$SERVICE"
	fi
}

summary() {
	echo
	if [ "$EXISTING" = yes ]; then
		echo "patchGate is updated. Backup of the previous installation:"
		echo "  $BACKUP"
		echo "  Undo: rcctl stop $SERVICE && tar -xzpf $BACKUP -C / && rcctl start $SERVICE"
	else
		echo "patchGate is installed."
	fi
	if [ -n "${web_listen:-}" ]; then
		case "$web_listen" in
		*:*) url_host=${web_listen%:*} port=${web_listen##*:} ;;
		*) url_host=$(egress_address) port=$web_listen ;;
		esac
		echo "  Web interface: https://${url_host:-<address>}:$port"
	fi
	sleep 2
	if [ -f "$WEB_CERT" ]; then
		echo "  Certificate of the web interface (compare in the browser):"
		echo "    $(openssl x509 -in "$WEB_CERT" -noout -fingerprint -sha256)"
	fi
	if [ "${ADMIN_HINT:-}" = yes ]; then
		echo "  Create the administrator account:"
		echo "    $BINARY -config $CONFIG -create-user admin -role admin"
		echo "    chown $SERVICE_USER:$SERVICE_USER $DATABASE*"
	fi
	if [ "${SQUID_CONF_HINT:-}" = yes ]; then
		echo "  $SQUID_CONF was kept. It needs"
		echo "    include $CONF_DIR/*.conf"
		echo "  before \"http_access deny all\" and the patchGate logformat"
		echo "  (see squid.conf.example)."
	fi
	echo "  The proxy only protects if the clients cannot reach the internet"
	echo "  directly: block their direct egress at the firewall (see README, Firewall)."
	if ! rcctl check ntpd >/dev/null 2>&1; then
		echo "  ntpd is not running; certificates and log times need a correct clock."
	fi
	if ! rcctl check smtpd >/dev/null 2>&1; then
		echo "  The daily e-mail summary needs smtpd: rcctl enable smtpd && rcctl start smtpd"
	fi
}

# main runs as one function, so that the shell has read the whole script
# before anything runs when it arrives through a pipe.
main() {
	[ "$(id -u)" -eq 0 ] || fail "must be run as root, for example: doas ksh install.sh"
	check_platform
	if [ ! -f "$HERE/patchgate" ] || [ ! -f "$HERE/config.example.yaml" ]; then
		download </dev/null
		return
	fi
	EXISTING=no
	if [ -f "$CONFIG" ] || [ -f "$DATABASE" ]; then
		EXISTING=yes
	fi
	install_requirements
	if [ "$EXISTING" = yes ]; then
		backup_existing
	fi
	install_files
	write_config
	write_doas_rules
	write_squid_conf
	create_admin
	start_services
	summary
}

main
