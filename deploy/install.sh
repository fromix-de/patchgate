#!/bin/ksh
#
# Installs or updates patchGate on OpenBSD (amd64). Runs as root.
#
# Releases are signed with signify(1). Install the FROMIX public key once as
# /etc/signify/fromix-patchgate-1.pub and compare its fingerprint with the
# one published by FROMIX through a second channel. Then download, verify,
# read and run:
#
#	base=https://github.com/fromix-de/patchgate/releases/latest/download
#	ftp -o install.sh $base/install.sh
#	ftp -o SHA256.sig $base/SHA256.sig
#	signify -C -p /etc/signify/fromix-patchgate-1.pub -x SHA256.sig install.sh
#	less install.sh
#	doas ksh install.sh
#
# From a release bundle: verify the archive with signify the same way
# before unpacking it, then run the install.sh inside it.
#
# Without a bundle next to it, the script downloads the release bundle
# (PATCHGATE_VERSION, default: the latest release), verifies its signify
# signature and runs the install.sh contained in it. Without the public key
# nothing is installed.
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
#	WEB_ADDRESS   IP address of the web interface; 0.0.0.0 = all interfaces;
#	              an IPv6 address follows after a blank
#	              (default: address of egress)
#	WEB_PORT      port of the web interface (default: 8443)
#	PROXY_LISTEN  proxy address ip:port, for IPv6 also "ip:port [ip]:port"
#	              (default: address of egress, port 3128)
#	PARENT_PROXY  parent proxy Squid forwards to, [user:password@]host[:port]
#	              (default: none; port 3128 if omitted). Later changed in the
#	              web interface.
#	PATCHGATE_SYSTEM=yes  gateOS only: enable the system pages (network,
#	              services, maintenance, access lists, system accounts) and
#	              the doas rule for gatectl; needs /usr/local/sbin/gatectl
#	SQUID_CONF_ACTION  replace | keep: write squid.conf from the template
#	              (default: replace, unless it already includes patchGate)
#	ADMIN_PASSWORD_FILE  file with the administrator password as its first
#	              line; creates the account without a terminal
#	ADMIN_PASSWORD_HASH_FILE  file with the bcrypt hash of the administrator
#	              password as its first line (cost at least auth.bcrypt_cost);
#	              creates the account without a terminal
#	CHROOT=yes    install into a system that is not running, e.g. from an
#	              installation image: no questions, addresses and ports are not
#	              checked against the running system, services are enabled
#	              but not started
#	FORCE=yes     install on an OpenBSD release that is not supported

set -eu

PRODUCT=patchGate
SERVICE=patchgate
SERVICE_USER=_patchgate
REPOSITORY=fromix-de/patchgate
ASSET=patchgate-openbsd-amd64
WANTED_VERSION=${PATCHGATE_VERSION:-latest}
SYSTEM_PAGES=${PATCHGATE_SYSTEM:-no}
PROGRAM_SERVICE=squid
HELPER_ACTIONS="status csr install discard ca restart"
SQUID_GROUP=_squid
SQUID=/usr/local/sbin/squid
CONF_DIR=/etc/squid/conf.d
WHITELIST_DIR=/etc/squid/whitelists
CONF_FILE=$CONF_DIR/patchgate.conf
SQUID_CONF=/etc/squid/squid.conf
SYSCTL_CONF=/etc/sysctl.conf
# Login class of Squid from the package, and its unchanged original.
SQUID_CLASS=/etc/login.conf.d/squid
SQUID_CLASS_SAMPLE=/usr/local/share/examples/login.conf.d/squid
# Open files of Squid, two for each forwarded connection, and of the whole
# system. The limits of the package end at about 2000 connections.
SQUID_FILES=16384
SYSTEM_FILES=32768
BACKUP_PATHS="$SQUID_CONF $CONF_FILE"
HERE=$(cd "$(dirname "$0")" && pwd)

. "$HERE/install-lib.sh"

# valid_proxy fails unless $1 is a port (all interfaces) or ip:port with a
# configured address for each protocol.
valid_proxy() {
	[ -n "$1" ] || { valid_port ""; return 1; }
	for value in $1; do
		valid_listen "$value" || return 1
	done
}

valid_listen() {
	case "$1" in
	\[*\]:*) address=${1%\]:*} address=${address#\[} ;;
	*:*) address=${1%:*} ;;
	*) valid_port "$1" && return 0 || return 1 ;;
	esac
	valid_address "$address" || return 1
	valid_port "${1##*:}"
}

# valid_parent fails unless $1 is empty or a parent proxy that patchGate
# accepts. The value goes through stdin, so that a password does not appear
# in the process list or in the message.
valid_parent() {
	[ -z "$1" ] && return 0
	if ! printf '%s\n' "$1" | "$BINARY" -parent-proxy >/dev/null 2>&1; then
		echo "invalid parent proxy, expected [user:password@]host[:port]"
		return 1
	fi
}

install_requirements() {
	if [ ! -x "$SQUID" ]; then
		step "package squid"
		pkg_add -I squid-- || fail "pkg_add squid failed"
	fi
	id "$SQUID_GROUP" >/dev/null 2>&1 || fail "user $SQUID_GROUP not found; is squid installed?"
}

# raise_limits allows Squid more open connections. Values set by the
# administrator are kept.
raise_limits() {
	step "connection limit of squid"
	if cmp -s "$SQUID_CLASS" "$SQUID_CLASS_SAMPLE"; then
		sed "s/:openfiles-\([a-z]*\)=[0-9]*:/:openfiles-\1=$SQUID_FILES:/" "$SQUID_CLASS_SAMPLE" >"$SQUID_CLASS.new" &&
			chmod 0644 "$SQUID_CLASS.new" && mv "$SQUID_CLASS.new" "$SQUID_CLASS" ||
			fail "$SQUID_CLASS not written"
		echo "    $SQUID_CLASS: $SQUID_FILES open files"
		SQUID_RESTART=yes
	else
		echo "    $SQUID_CLASS is already adjusted, left unchanged"
	fi
	if grep -Eq '^[[:space:]]*kern\.maxfiles[[:space:]]*=' "$SYSCTL_CONF" 2>/dev/null; then
		echo "    kern.maxfiles is set in $SYSCTL_CONF, left unchanged"
		return
	fi
	echo "    $SYSCTL_CONF: kern.maxfiles=$SYSTEM_FILES"
	echo "kern.maxfiles=$SYSTEM_FILES" >>"$SYSCTL_CONF"
	if [ "$CHROOT" != yes ] && [ "$(sysctl -n kern.maxfiles)" -lt "$SYSTEM_FILES" ]; then
		sysctl kern.maxfiles="$SYSTEM_FILES" >/dev/null
	fi
}

# install_product runs the steps between the backup and the start.
install_product() {
	add_user "$SERVICE_USER" "$PRODUCT"
	# Read access to the Squid access log via the squid group.
	usermod -G "$SQUID_GROUP" "$SERVICE_USER"
	install_service
	install -d -o "$SERVICE_USER" -g "$SQUID_GROUP" -m 0755 "$CONF_DIR" "$WHITELIST_DIR"
	if [ ! -f "$CONF_FILE" ]; then
		install -o "$SERVICE_USER" -g "$SQUID_GROUP" -m 0640 /dev/null "$CONF_FILE"
	fi
	raise_limits
	write_config
	write_doas_rules
	write_squid_conf
	write_newsyslog_rules
}

# ask_options asks for the addresses of the proxy.
ask_options() {
	proxy_listen=$(ask_valid "Proxy address for the clients (ip:port, or port for all interfaces)" \
		"${PROXY_LISTEN:-${address:+$address:}3128}" valid_proxy)
	parent=$(ask_valid "Parent proxy for patchGate, [user:password@]host[:port] (empty = none)" \
		"${PARENT_PROXY:-}" valid_parent)
}

# set_options writes them into config.yaml. Squid starts before patchGate and
# ends without a port: until patchGate writes $CONF_FILE, it has only the
# port and squid.conf denies every request.
set_options() {
	sed -i -e "s|^  listen: \"3128\"|  listen: \"$proxy_listen\"|" "$CONFIG"
	# The parent proxy goes before shutdown_lifetime, in the squid section;
	# patchgate writes the lines, so that the password is quoted correctly.
	if [ -n "$parent" ]; then
		lines=$(printf '%s\n' "$parent" | "$BINARY" -parent-proxy) || fail "invalid parent proxy"
		grep -q '^  shutdown_lifetime:' "$CONFIG" || fail "unexpected squid section in configuration template"
		PARENT_LINES=$lines awk '/^  shutdown_lifetime:/ { print ENVIRON["PARENT_LINES"] } { print }' \
			"$CONFIG" >"$CONFIG.new" && chown root:"$SERVICE_USER" "$CONFIG.new" && chmod 0640 "$CONFIG.new" &&
			mv "$CONFIG.new" "$CONFIG" || fail "could not write $CONFIG"
	fi
	if [ ! -s "$CONF_FILE" ]; then
		for listen in $proxy_listen; do echo "http_port $listen"; done >"$CONF_FILE"
	fi
}

program_doas_rules() {
	for action in parse reconfigure; do
		add_doas_rule "permit nopass $SERVICE_USER as root cmd $SQUID args -k $action"
	done
}

# write_squid_conf replaces squid.conf with the template, unless it already
# includes the patchGate rules or the answer is "keep".
write_squid_conf() {
	step "squid.conf"
	if [ -f "$SQUID_CONF" ] && grep -q "^include $CONF_DIR/" "$SQUID_CONF"; then
		echo "    includes patchGate already"
		comment_managed_directives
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
		comment_managed_directives
		SQUID_CONF_HINT=yes
		;;
	*) fail "answer replace or keep" ;;
	esac
}

# comment_managed_directives comments out the directives in squid.conf that
# patchGate writes into its include file: proxy port, TLS, forwarded_for, via,
# logfile_rotate and the access log it reads. Kept lines would open a second
# port, override the values or write every log entry twice. Other access_log
# lines stay.
comment_managed_directives() {
	access_log=$(access_log_file)
	pattern='^[[:space:]]*((http_port|https_port|sslcrtd_program|sslcrtd_children|tls_outgoing_options|forwarded_for|via|logfile_rotate)([[:space:]]|$)'
	pattern="$pattern|logformat[[:space:]]+patchgate[[:space:]]|access_log[[:space:]]+([a-z]+:)?$access_log([[:space:]]|\$))"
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
		echo "    directives now written by patchGate commented out, backup: $SQUID_CONF.bak"
	fi
}

# access_log_file prints the access log of Squid named in the configuration.
access_log_file() {
	file=$(awk '$1 == "access_log:" { gsub(/["\047]/, "", $2); print $2; exit }' "$CONFIG")
	echo "${file:-/var/squid/logs/access.log}"
}

# write_newsyslog_rules rotates the logs of Squid every night and keeps seven
# days. The B flag keeps newsyslog from writing a line of its own into the
# file.
write_newsyslog_rules() {
	step "log rotation"
	for file in "$(access_log_file)" /var/squid/logs/cache.log; do
		add_newsyslog_rule "$file" "$SQUID_GROUP:$SQUID_GROUP" "7 * @T00 ZB \"$SQUID -k rotate\""
	done
}

# start_program restarts a running Squid for new limits. patchGate writes the
# proxy port at its first start and restarts Squid with it.
start_program() {
	if [ "${SQUID_RESTART:-no}" = yes ] && rcctl check squid >/dev/null 2>&1; then
		echo "    restarting squid with the new connection limit"
		rcctl restart squid
	fi
}

product_hints() {
	if [ "${SQUID_CONF_HINT:-}" = yes ]; then
		echo "  $SQUID_CONF was kept. It needs"
		echo "    include $CONF_DIR/*.conf"
		echo "  before \"http_access deny all\" (see squid.conf.example)."
	fi
	echo "  The proxy only protects if the clients cannot reach the internet"
	echo "  directly: block their direct egress at the firewall (see manual, Firewall)."
}

main
