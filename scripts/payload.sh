#!/bin/sh
# Runs as root from the odhcpd leasetrigger.
if [ -f /tmp/root-ran ]; then
	exit 0
fi
echo "uid=$(id -u)" > /tmp/root-ran
printf 'SSH' | /usr/bin/prst_tool -w misc
/etc/init.d/dropbear start
/usr/sbin/odhcpd-update
echo "misc=$(/usr/bin/prst_tool -r misc 2>/dev/null)" > /tmp/root-done
exit 0
