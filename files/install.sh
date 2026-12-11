#!/bin/sh
# Installs gl-agh-bridge on a GL.iNet router (run as root on the router,
# from the folder you unpacked). Safe to run again to update.
set -e
cd "$(dirname "$0")"

BIN=/usr/bin/gl-agh-bridge
INIT=/etc/init.d/gl-agh-bridge
CONF=/etc/gl-agh-bridge.conf

[ "$(id -u)" = 0 ] || { echo "Run this as root on the router."; exit 1; }
[ "$(uname -m)" = aarch64 ] || { echo "This build is for aarch64 routers (Flint 2); found $(uname -m)."; exit 1; }
[ -f gl-agh-bridge ] || { echo "gl-agh-bridge binary not found next to install.sh"; exit 1; }

if [ -f sha256sums.txt ] && command -v sha256sum >/dev/null; then
	sha256sum -c sha256sums.txt >/dev/null || { echo "Checksum mismatch: the download is damaged."; exit 1; }
fi

[ -x "$INIT" ] && "$INIT" stop >/dev/null 2>&1 || true

cp gl-agh-bridge "$BIN.new" && chmod 0755 "$BIN.new" && mv "$BIN.new" "$BIN"
cp gl-agh-bridge.init "$INIT" && chmod 0755 "$INIT"

NEWPASS=""
if [ ! -f "$CONF" ]; then
	NEWPASS="$("$BIN" genpass)"
	umask 077
	sed "s/^BRIDGE_PASSWORD=.*/BRIDGE_PASSWORD=$NEWPASS/" gl-agh-bridge.conf.example > "$CONF"
fi
chmod 600 "$CONF"

# Keep the bridge across firmware updates done with "Keep settings".
for f in "$BIN" "$INIT" "$CONF" /etc/rc.d/S99gl-agh-bridge; do
	grep -qxF "$f" /etc/sysupgrade.conf 2>/dev/null || echo "$f" >> /etc/sysupgrade.conf
done

PORT="$(sed -n 's/^LISTEN=.*:\([0-9]*\)$/\1/p' "$CONF")"
if netstat -tln 2>/dev/null | grep -q ":${PORT:-3001} "; then
	echo "Warning: port ${PORT:-3001} is already in use. Change LISTEN in $CONF."
fi

echo
echo "== Self-test =="
"$BIN" -c "$CONF" selftest || echo "(Self-test reported a problem; see above.)"

"$INIT" enable
"$INIT" start

LANIP="$(uci -q get network.lan.ipaddr | cut -d/ -f1)"
USER="$(sed -n 's/^BRIDGE_USER=//p' "$CONF")"
echo
echo "== Done =="
echo "In the AdGuard Home Remote app:"
echo "  Protocol : HTTP"
echo "  Host     : ${LANIP:-<router IP>}"
echo "  Port     : ${PORT:-3001}"
echo "  Username : $USER"
if [ -n "$NEWPASS" ]; then
	echo "  Password : $NEWPASS"
	echo "(Stored in $CONF. Write it down or put it in your password manager.)"
else
	echo "  Password : unchanged, see BRIDGE_PASSWORD in $CONF"
fi
echo "Logs: logread -e gl-agh-bridge"
