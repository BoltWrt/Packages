#!/bin/sh

. /usr/share/passwall2/utils.sh
LOCK_FILE=${LOCK_PATH}/${CONFIG}_monitor.lock

ENABLED=$(config_n_get @global[0] enabled 0)
[ "$ENABLED" = 1 ] || [ "$(config_n_get @global[0] acl_enable 0)" = 1 ] || exit 0
ENABLED=$(config_n_get @global_delay[0] start_daemon 0)
[ "$ENABLED" = 1 ] || exit 0
exec 8>"$LOCK_FILE" || exit 1
flock -xn 8 || exit 0
sleep 58s
while [ "$ENABLED" -eq 1 ]; do
	[ -d ${TMP_SCRIPT_FUNC_PATH} ] && {
		for filename in $(ls ${TMP_SCRIPT_FUNC_PATH} | grep -v "^_"); do
			cmd=$(cat ${TMP_SCRIPT_FUNC_PATH}/${filename})
			cmd_check=$(echo $cmd | awk -F '>' '{print $1}')
			escape_cmd="$(echo $cmd_check | sed 's/[^a-zA-Z0-9]/\\&/g')"
			icount=$(busybox pgrep -f "${escape_cmd}" | wc -l)
			if [ $icount = 0 ]; then
				log 0 "A managed process stopped; requesting a coordinated service restart."
				"/etc/init.d/$CONFIG" restart monitor >/dev/null 2>&1 8>&- &
				exit 0
			fi
		done
	}

	sleep 58s
done
