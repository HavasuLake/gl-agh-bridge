#!/bin/sh
# Removes gl-agh-bridge from the router. AdGuard Home itself is not touched.
INIT=/etc/init.d/gl-agh-bridge
[ -x "$INIT" ] && { "$INIT" stop; "$INIT" disable; }
rm -f /usr/bin/gl-agh-bridge "$INIT" /etc/gl-agh-bridge.conf
if [ -f /etc/sysupgrade.conf ]; then
	grep -v -e '^/usr/bin/gl-agh-bridge$' -e '^/etc/init.d/gl-agh-bridge$' \
		-e '^/etc/gl-agh-bridge.conf$' -e '^/etc/rc.d/S99gl-agh-bridge$' \
		/etc/sysupgrade.conf > /tmp/sysupgrade.conf.new
	cat /tmp/sysupgrade.conf.new > /etc/sysupgrade.conf
	rm -f /tmp/sysupgrade.conf.new
fi
echo "gl-agh-bridge removed."
