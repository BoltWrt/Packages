#!/bin/sh

DIR="$(cd "$(dirname "$0")" && pwd)"
MY_PATH=$DIR/iptables.sh
UTILS_PATH=$DIR/utils.sh
IPSET_LOCAL="psw2_local"
IPSET_DIRECT="psw2_direct"
IPSET_VPS="psw2_vps"
IPSET_WAN="psw2_wan"

IPSET_LOCAL6="psw2_local6"
IPSET_DIRECT6="psw2_direct6"
IPSET_VPS6="psw2_vps6"
IPSET_WAN6="psw2_wan6"

FWMARK="0x50535732"

ipt=$(command -v iptables-legacy || command -v iptables)
ip6t=$(command -v ip6tables-legacy || command -v ip6tables)

ipt_n="$ipt -t nat -w"
ipt_m="$ipt -t mangle -w"
ip6t_n="$ip6t -t nat -w"
ip6t_m="$ip6t -t mangle -w"
[ -z "$ip6t" -o -z "$(lsmod | grep 'ip6table_nat')" ] && ip6t_n="eval #$ip6t_n"
[ -z "$ip6t" -o -z "$(lsmod | grep 'ip6table_mangle')" ] && ip6t_m="eval #$ip6t_m"
FWI=$(uci -q get firewall.passwall2.path 2>/dev/null)
FAKE_IP="198.18.0.0/16"
FAKE_IP_6="2001:2::/48"


# Keep real executable paths/getters intact. One journal crosses pipelines,
# command substitutions and this backend's CLI helpers, without command shims.
fw_note() {
	[ -n "$FW_ERROR_FILE" ] && printf '%s\n' "$1 $2" >> "$FW_ERROR_FILE"
	printf 'passwall2 iptables failure rc=%s: %s\n' "$1" "$2" >&2
}
fw_begin() {
	[ -n "$TMP_PATH" ] || . "$UTILS_PATH"
	FW_JOB_PIDS=""
	if [ -n "$FW_ERROR_FILE" ]; then
		case "$FW_ERROR_FILE" in "$TMP_PATH"/.iptables-error.*) ;; *) return 1 ;; esac
		[ -f "$FW_ERROR_FILE" ] && [ ! -L "$FW_ERROR_FILE" ] || return 1
		FW_ERROR_OWNER=0
	else
		mkdir -p "$TMP_PATH" || return 1
		FW_ERROR_FILE="$TMP_PATH/.iptables-error.$$"
		: > "$FW_ERROR_FILE" || return 1
		export FW_ERROR_FILE
		FW_ERROR_OWNER=1
	fi
}
fw_result() { [ -f "$FW_ERROR_FILE" ] && [ ! -s "$FW_ERROR_FILE" ]; }
fw_wait() {
	local pid status=0
	for pid in $FW_JOB_PIDS; do wait "$pid" || status=1; done
	FW_JOB_PIDS=""
	return "$status"
}
fw_end() {
	local status=$1
	fw_wait || status=1
	fw_result || status=1
	if [ "$FW_ERROR_OWNER" = 1 ]; then
		rm -f "$FW_ERROR_FILE" || status=1
		unset FW_ERROR_FILE
	fi
	return "$status"
}
fw_background() {
	local status
	"$@"; status=$?
	[ "$status" = 0 ] || fw_note "$status" "background $*"
	return "$status"
}
fw_ipt() {
	local binary=$1 status mutate=0 arg
	shift
	# Preserve the original explicitly disabled IPv6-table sentinel.
	if [ "$binary" = eval ]; then case "$1" in \#*) return 0 ;; esac; fi
	case "$binary" in *-restore) mutate=1 ;; esac
	for arg in "$@"; do
		case "$arg" in
			-A|-I|-D|-N|-F|-X|-R|--append|--insert|--delete|--new-chain|--flush|--delete-chain|--replace) mutate=1; break ;;
			-L|-S|-C|-nL|--list|--list-rules|--check) break ;;
		esac
	done
	command "$binary" "$@"; status=$?
	[ "$status" = 0 ] || [ "$mutate" = 0 ] || fw_note "$status" "$binary $*"
	return "$status"
}
fw_ipset() {
	local arg status mutate=0
	for arg in "$@"; do
		case "$arg" in create|add|del|destroy|flush|restore|rename|swap|-N|-A|-D|-X|-F|-R|-E|-W) mutate=1; break ;; list|save|test|-L|-S|-T) break ;; esac
	done
	command ipset "$@"; status=$?
	[ "$status" = 0 ] || [ "$mutate" = 0 ] || fw_note "$status" "ipset $*"
	return "$status"
}
fw_ip() {
	local status
	command ip "$@"; status=$?
	[ "$status" = 0 ] || fw_note "$status" "ip $*"
	return "$status"
}
fw_action() {
	local status=0
	fw_begin || return 1
	"$@" || status=1
	fw_end "$status"
}

# Parse only iptables serialization, never evaluate it as shell. Foreign quoted
# comments containing command-looking tokens cannot become owned jump targets.
fw_owned() {
	lua - "$1" "$2" "$DIRECT_GID" "$FWMARK" "${3:-}" <<'LUA'
local mode,path,gid,mark,chain=arg[1],arg[2],arg[3],arg[4],arg[5]
local own={PSW2=true,PSW2_OUTPUT=true,PSW2_DNS=true,PSW2_RULE=true}
local function words(s)
 local out,buf,quote={},'',nil;local i=1;local started=false
 while i<=#s do local c=s:sub(i,i)
  if quote then
   if c==quote then quote=nil elseif c==string.char(92) and quote=='"' then i=i+1;assert(i<=#s);buf=buf..s:sub(i,i) else buf=buf..c end
  elseif c=='"' or c=="'" then quote=c;started=true
  elseif c==string.char(92) then i=i+1;assert(i<=#s);buf=buf..s:sub(i,i);started=true
  elseif c:match('%s') then if started then out[#out+1]=buf;buf='';started=false end
  else buf=buf..c;started=true end;i=i+1
 end
 assert(not quote,'unterminated iptables serialization');if started then out[#out+1]=buf end;return out
end
local indices,n={},0
for line in assert(io.open(path,'r')):lines() do
 local s=line:gsub('^%[%d+:%d+%]%s+','');local declaration=s:match('^:([^%s]+)') or s:match('^%-N ([^%s]+)$')
 if mode=='chains' then if own[declaration] then print(declaration) end
 elseif declaration then if mode=='extract' and own[declaration] then print(line) end
 elseif s:match('^%-A ') then
  local t=words(s);local source=t[2];local function value(key)for i=3,#t-1 do if t[i]==key then return t[i+1]end end end
  local jump=value('-j') or value('-g');local comment=value('--comment');local builtin=source=='OUTPUT' or source=='PREROUTING'
  local marker=source=='OUTPUT' and (
   (comment=='PSW2_DIRECT' and jump=='RETURN' and value('--gid-owner')==gid) or
   (comment=='PSW2_DNS' and jump=='REDIRECT' and value('-o')=='lo' and value('--dport')=='53' and (value('-p')=='tcp' or value('-p')=='udp')) or
   (comment=='mangle-OUTPUT-PSW2' and jump=='RETURN' and (value('-o')=='lo' or value('--mark')==mark)))
  local owned=own[source] or (builtin and own[jump]) or marker
  if mode=='indices' and source==chain then n=n+1;if owned then indices[#indices+1]=n end
  elseif mode=='extract' and owned and not (source=='OUTPUT' and comment=='PSW2_DIRECT' and marker) and not (builtin and jump=='PSW2') then
   if builtin then line=line:gsub('^%-A '..source..' ','-I '..source..' 1 ',1) end;print(line)
  end
 elseif mode=='extract' and (s:sub(1,1)=='*' or s=='COMMIT') then print(line) end
end
if mode=='indices' then for i=#indices,1,-1 do print(indices[i]) end end
LUA
}

fw_delete_chains() {
	local prefix=$1 listing chain status=0; shift
	listing=$(fw_ipt $prefix -S) || return 1
	for chain in "$@"; do
		printf '%s\n' "$listing" | grep -Fxq -- "-N $chain" || continue
		fw_ipt $prefix -F "$chain" || status=1
	done
	for chain in "$@"; do
		printf '%s\n' "$listing" | grep -Fxq -- "-N $chain" || continue
		fw_ipt $prefix -X "$chain" || status=1
	done
	return "$status"
}
fw_remove_rules() {
	local family binary tables table listing indices chains chain index status=0
	for family in 4 6; do
		binary=$ipt; [ "$family" = 6 ] && binary=$ip6t
		[ -n "$binary" ] || continue
		local names=/proc/net/ip_tables_names
		[ "$family" = 6 ] && names=/proc/net/ip6_tables_names
		tables=$(cat "$names") || { status=1; continue; }
		for table in nat mangle; do
			printf '%s\n' "$tables" | grep -Fxq "$table" || continue
			listing="$TMP_PATH/.iptables-list-$family-$table.$$"
			fw_ipt "$binary" -t "$table" -w -S > "$listing" || { status=1; continue; }
			for chain in PREROUTING OUTPUT; do
				indices=$(fw_owned indices "$listing" "$chain") || { status=1; continue; }
				for index in $indices; do fw_ipt "$binary" -t "$table" -w -D "$chain" "$index" || status=1; done
			done
			# Never remove a foreign-chain reference to force an owned chain free.
			chains=$(fw_owned chains "$listing") || { status=1; continue; }
			for chain in $chains; do fw_ipt "$binary" -t "$table" -w -F "$chain" || status=1; done
			for chain in $chains; do fw_ipt "$binary" -t "$table" -w -X "$chain" || status=1; done
			rm -f "$listing" || status=1
		done
	done
	return "$status"
}
fw_remove_policy() {
	local family rules routes count i prefix metric status=0
	for family in 4 6; do
		rules=$(command ip -$family rule show) || { status=1; continue; }
		count=$(printf '%s\n' "$rules" | awk -v m="$FWMARK" '$1=="999:" {mark=0;tab=0;for(i=2;i<NF;i++){if($i=="fwmark" && ($(i+1)==m || $(i+1)==m"/0xffffffff"))mark=1;if(($i=="lookup" || $i=="table") && $(i+1)=="999")tab=1}if(mark&&tab)print 1}')
		for i in $count; do fw_ip -$family rule del priority 999 fwmark "$FWMARK" table 999 || status=1; done
		routes=$(command ip -$family route show table all) || { status=1; continue; }
		prefix=0.0.0.0/0; metric=0
		[ "$family" = 6 ] && { prefix=::/0; metric=1024; }
		count=$(printf '%s\n' "$routes" | awk -v p="$prefix" -v expected="$metric" '$1=="local" && ($2=="default" || $2==p) {dev=0;tab=0;metric=0;proto="boot";for(i=3;i<NF;i++){if($i=="dev" && $(i+1)=="lo")dev=1;if($i=="table" && $(i+1)=="999")tab=1;if($i=="metric")metric=$(i+1);if($i=="proto")proto=$(i+1)}if(dev&&tab&&metric==expected&&proto=="boot")print 1}')
		for i in $count; do fw_ip -$family route del local "$prefix" dev lo table 999 metric "$metric" || status=1; done
	done
	return "$status"
}

factor() {
	if [ -z "$1" ] || [ -z "$2" ]; then
		echo ""
	elif [ "$1" == "1:65535" ]; then
		echo ""
	else
		echo "$2 $1"
	fi
}

dst() {
	echo "-m set $2 --match-set $1 dst"
}

comment() {
	# This fragment is also consumed by add_port_rules' eval. Keep diagnostics
	# to one shell-safe argument; the original remark is retained in the UI/log.
	local name=$(printf '%s' "$1" | LC_ALL=C tr -c 'a-zA-Z0-9_.:-' '_')
	[ -n "$name" ] || name=ACL
	printf '%s\n' "-m comment --comment ${name}"
}

# Resolves invalid IP addresses for ports exceeding 15; it supports single ports and port ranges.
add_port_rules() {
	local ipt_cmd="$1"
	local port_list="$2"
	local target="$3"
	echo "$port_list" | grep -vq '[0-9]' && return
	port_list=$(echo "$port_list" | tr -d ' ' | sed 's/-/:/g' | tr ',' '\n' | awk '!a[$0]++' | grep -v '^$')
	[ -z "$port_list" ] && return
	if echo "$port_list" | grep -q '^1:65535$'; then
		eval "fw_ipt $ipt_cmd $target"
		return
	fi
	local multiport_ports=""
	local range_ports=""
	local count=0
	local port
	for port in $port_list; do
		if echo "$port" | grep -q ':'; then
			range_ports="$range_ports $port"
		else
			multiport_ports="$multiport_ports,$port"
			count=$((count + 1))
			if [ "$count" -eq 15 ]; then
				eval "fw_ipt $ipt_cmd -m multiport --dport ${multiport_ports#,} $target"
				multiport_ports=""
				count=0
			fi
		fi
	done
	if [ -n "$multiport_ports" ]; then
		eval "fw_ipt $ipt_cmd -m multiport --dport ${multiport_ports#,} $target"
	fi
	for port in $range_ports; do
		eval "fw_ipt $ipt_cmd --dport $port $target"
	done
}

destroy_ipset() {
	local names name status=0
	names=$(fw_ipset list -name) || return 1
	for name in "$@"; do
		printf '%s\n' "$names" | grep -Fxq "$name" || continue
		fw_ipset -q -F "$name" || status=1
		fw_ipset -q -X "$name" || status=1
	done
	return "$status"
}

insert_rule_before() {
	[ $# -ge 3 ] || {
		return 1
	}
	local ipt_tmp="${1}"; shift
	local chain="${1}"; shift
	local keyword="${1}"; shift
	local rule="${1}"; shift
	local default_index="${1}"; shift
	default_index=${default_index:-0}
	local listing
	listing=$(fw_ipt $ipt_tmp -n -L $chain --line-numbers 2>/dev/null) || return 1
	local _index=$(printf '%s\n' "$listing" | grep "$keyword" | head -n 1 | awk '{print $1}')
	if [ -z "${_index}" ] && [ "${default_index}" = "0" ]; then
		fw_ipt $ipt_tmp -A $chain $rule
	else
		if [ -z "${_index}" ]; then
			_index=${default_index}
		fi
		fw_ipt $ipt_tmp -I $chain $_index $rule
	fi
}

insert_rule_after() {
	[ $# -ge 3 ] || {
		return 1
	}
	local ipt_tmp="${1}"; shift
	local chain="${1}"; shift
	local keyword="${1}"; shift
	local rule="${1}"; shift
	local default_index="${1}"; shift
	default_index=${default_index:-0}
	local listing
	listing=$(fw_ipt $ipt_tmp -n -L $chain --line-numbers 2>/dev/null) || return 1
	local _index=$(printf '%s\n' "$listing" | grep "$keyword" | awk 'END {print}' | awk '{print $1}')
	if [ -z "${_index}" ] && [ "${default_index}" = "0" ]; then
		fw_ipt $ipt_tmp -A $chain $rule
	else
		if [ -n "${_index}" ]; then
			_index=$((_index + 1))
		else
			_index=${default_index}
		fi
		fw_ipt $ipt_tmp -I $chain $_index $rule
	fi
}

RULE_LAST_INDEX() {
	[ $# -ge 3 ] || {
		log_i18n 1 "Incorrect index listing method (%s), execution terminated!" "iptables"
		return 1
	}
	local ipt_tmp="${1}"; shift
	local chain="${1}"; shift
	local list="${1}"; shift
	local default="${1:-0}"; shift
	local listing
	listing=$(fw_ipt $ipt_tmp -n -L $chain --line-numbers 2>/dev/null) || return 1
	local _index=$(printf '%s\n' "$listing" | grep "$list" | head -n 1 | awk '{print $1}')
	echo "${_index:-${default}}"
}

REDIRECT() {
	local s="-j REDIRECT"
	[ -n "$1" ] && {
		local s="$s --to-ports $1"
		[ "$2" == "TPROXY" ] && {
			local mark="-m mark --mark ${FWMARK}"
			s="${mark} -j TPROXY --on-port $1"
		}
	}
	echo $s
}

get_redirect_ipt() {
	echo "$(REDIRECT $2 $3)"
}

get_redirect_ip6t() {
	echo "$(REDIRECT $2 $3)"
}

gen_shunt_list() {
	local node=${1}
	local shunt_list4_var_name=${2}
	local shunt_list6_var_name=${3}
	[ -z "$node" ] && continue
	unset ${shunt_list4_var_name}
	unset ${shunt_list6_var_name}
	local _SHUNT_LIST4 _SHUNT_LIST6
	local USE_SHUNT_NODE=0
	NODE_PROTOCOL=$(config_n_get $node protocol)
	[ "$NODE_PROTOCOL" = "_shunt" ] && USE_SHUNT_NODE=1
	[ "$USE_SHUNT_NODE" = "1" ] && {
		local enable_geoview_ip=$(config_n_get $node enable_geoview_ip 0)
		[ -z "$(first_type geoview)" ] && enable_geoview_ip=0
		local preloading=0
		preloading=$enable_geoview_ip
		[ "${preloading}" = "1" ] && {
			local default_node=$(config_n_get ${node} default_node _direct)
			local default_outbound="redirect"
			[ "$default_node" = "_direct" ] && default_outbound="direct"
			local shunt_ids=$(uci show $CONFIG | grep "=shunt_rules" | awk -F '.' '{print $2}' | awk -F '=' '{print $1}')
			local shunt_group=$(config_n_get $node shunt_group)
			for shunt_id in $shunt_ids; do
				[ "${shunt_group}" != "$(config_n_get ${shunt_id} group)" ] && continue
				local shunt_node=$(config_n_get ${node} "${shunt_id}")
				[ -n "$shunt_node" ] && {
					local ipset_v4="psw2_${node}_${shunt_id}"
					local ipset_v6="psw2_${node}_${shunt_id}6"
					fw_ipset -! create $ipset_v4 nethash maxelem 1048576
					fw_ipset -! create $ipset_v6 nethash family inet6 maxelem 1048576
					local outbound="redirect"
					[ "$shunt_node" = "_direct" ] && outbound="direct"
					[ "$shunt_node" = "_default" ] && outbound="${default_outbound}"
					_SHUNT_LIST4="${_SHUNT_LIST4} ${ipset_v4}:${outbound}"
					_SHUNT_LIST6="${_SHUNT_LIST6} ${ipset_v6}:${outbound}"

					config_n_get $shunt_id ip_list | sed 's/#.*//' | grep -E "(\.((2(5[0-5]|[0-4][0-9]))|[0-1]?[0-9]{1,2})){3}" | sed -e "s/^/add $ipset_v4 &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
					config_n_get $shunt_id ip_list | sed 's/#.*//' | grep -E "([A-Fa-f0-9]{1,4}::?){1,7}[A-Fa-f0-9]{1,4}" | sed -e "s/^/add $ipset_v6 &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
					[ "${enable_geoview_ip}" = "1" ] && {
						local _geoip_code=$(config_n_get $shunt_id ip_list | tr -s "\r\n" "\n" | sed -e "/^$/d" | grep -E "^geoip:" | grep -v "^geoip:private" | sed -E 's/^geoip:(.*)/\1/' | sed ':a;N;$!ba;s/\n/,/g')
						[ -n "$_geoip_code" ] && {
							get_geoip $_geoip_code ipv4 | grep -E "(\.((2(5[0-5]|[0-4][0-9]))|[0-1]?[0-9]{1,2})){3}" | sed -e "s/^/add $ipset_v4 &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
							get_geoip $_geoip_code ipv6 | grep -E "([A-Fa-f0-9]{1,4}::?){1,7}[A-Fa-f0-9]{1,4}" | sed -e "s/^/add $ipset_v6 &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
							#log 3 "$(i18n "parse the traffic splitting rules[%s]-[geoip:%s] add to %s to complete." "${shunt_id}" "${_geoip_code}" "IPSET[${ipset_v4},${ipset_v6}]")"
						}
					}
				}
			done
		}
		local direct_ipset4=$(get_cache_var "node_${node}_direct_ipset4")
		[ -n "${direct_ipset4}" ] && {
			fw_ipset -! create ${direct_ipset4} iphash maxelem 1048576 timeout 259200
			_SHUNT_LIST4="${_SHUNT_LIST4} ${direct_ipset4}:direct"
		}
		local direct_ipset6=$(get_cache_var "node_${node}_direct_ipset6")
		[ -n "${direct_ipset6}" ] && {
			fw_ipset -! create ${direct_ipset6} iphash family inet6 maxelem 1048576 timeout 259200
			_SHUNT_LIST6="${_SHUNT_LIST6} ${direct_ipset6}:direct"
		}
	}
	[ -n "${_SHUNT_LIST4}" ] && eval ${shunt_list4_var_name}=\"${_SHUNT_LIST4}\"
	[ -n "${_SHUNT_LIST6}" ] && eval ${shunt_list6_var_name}=\"${_SHUNT_LIST6}\"
	set_cache_var "node_${node}_gen_shunt_list" "1"
}

add_shunt_t_rule() {
	local shunt_args=${1}
	local t_args=${2}
	local t_jump_args=${3}
	local t_ports_args=${4}
	[ -n "${shunt_args}" ] && {
		for j in ${shunt_args}; do
			local _set_name=$(echo ${j} | awk -F ':' '{print $1}')
			local _outbound=$(echo ${j} | awk -F ':' '{print $2}')
			[ -n "${_set_name}" ] && [ -n "${_outbound}" ] && {
				local _t_arg="${t_jump_args}"
				[ "${_outbound}" = "direct" ] && _t_arg="-j RETURN"
				if [ -z "${t_ports_args}" ] || [ "${t_ports_args}" == "1:65535" ]; then
					fw_ipt ${t_args} $(dst ${_set_name}) ${_t_arg}
				else
					add_port_rules "${t_args} $(dst ${_set_name})" "${t_ports_args}" "${_t_arg}"
				fi
			}
		done
	}
}

load_acl() {
	local flag remarks interface tcp_no_redir_ports udp_no_redir_ports tcp_redir_ports udp_redir_ports
	local client_proxy local_proxy node use node_remarks redir_port
	log_i18n 1 "Access Control:"
	acl_node || return 1
	for sid in $(jsonfilter -s "${ACL_JSON}" -e '$.acl[*].flag'); do
		. "${TMP_ACL_PATH}/${sid}/var"

		[ -z "$(get_cache_var "node_${node}_gen_shunt_list")" ] && [ -n "${node}" ] && gen_shunt_list "${node}" shunt_list4 shunt_list6
		[ -n "${use}" ] && local dns_redirect_port=$(get_cache_var "ACL_${use}_dns_port")

		local ipt_tmp=$ipt_n
		[ -n "${is_tproxy}" ] && ipt_tmp=$ipt_m

		[ "${local_proxy}" = "1" ] && {
			msg="$(i18n "[Local],")"
			[ -n "$tcp_no_redir_ports" ] && {
				add_port_rules "$ipt_tmp -A PSW2_OUTPUT -p tcp" $tcp_no_redir_ports "-j RETURN"
				add_port_rules "$ip6t_m -A PSW2_OUTPUT -p tcp" $tcp_no_redir_ports "-j RETURN"
				if ! has_1_65535 "$tcp_no_redir_ports"; then
					log 2 "${msg}$(i18n "not proxy %s port [%s]" "TCP" "${tcp_no_redir_ports}")"
				else
					no_tcp_local_proxy="1"
					log 2 "${msg}$(i18n "not proxy all %s" "TCP")"
				fi
			}
			[ -n "$udp_no_redir_ports" ] && {
				add_port_rules "$ipt_m -A PSW2_OUTPUT -p udp" $udp_no_redir_ports "-j RETURN"
				add_port_rules "$ip6t_m -A PSW2_OUTPUT -p udp" $udp_no_redir_ports "-j RETURN"
				if ! has_1_65535 "$udp_no_redir_ports"; then
					log 2 "${msg}$(i18n "not proxy %s port [%s]" "UDP" "${udp_no_redir_ports}")"
				else
					no_udp_local_proxy="1"
					log 2 "${msg}$(i18n "not proxy all %s" "UDP")"
				fi
			}

			local comment_l="$(i18n "Local")"

			if [ -n "$node" ] && ([ -z "$no_tcp_local_proxy" ] || [ -z "$no_udp_local_proxy" ]); then
				[ -n "$dns_redirect_port" ] && {
					#$ipt_m -A PSW2_OUTPUT $(comment "${comment_l}") -p udp --dport 53 -j ACCEPT
					#$ipt_m -A PSW2_OUTPUT $(comment "${comment_l}") -p tcp --dport 53 -j ACCEPT
					#$ip6t_m -A PSW2_OUTPUT $(comment "${comment_l}") -p udp  --dport 53 -j ACCEPT 2>/dev/null
					#$ip6t_m -A PSW2_OUTPUT $(comment "${comment_l}") -p tcp --dport 53 -j ACCEPT 2>/dev/null
					fw_ipt $ipt_n -A OUTPUT $(comment "PSW2_DNS") -p udp -o lo --dport 53 -j REDIRECT --to-ports $dns_redirect_port
					fw_ipt $ip6t_n -A OUTPUT $(comment "PSW2_DNS") -p udp -o lo --dport 53 -j REDIRECT --to-ports $dns_redirect_port 2>/dev/null
					fw_ipt $ipt_n -A OUTPUT $(comment "PSW2_DNS") -p tcp -o lo --dport 53 -j REDIRECT --to-ports $dns_redirect_port
					fw_ipt $ip6t_n -A OUTPUT $(comment "PSW2_DNS") -p tcp -o lo --dport 53 -j REDIRECT --to-ports $dns_redirect_port 2>/dev/null
					log 2 "${msg}$(i18n "DNS will redirected to the dedicated DNS server [%s]." "${dns_redirect_port}")"
				}
			fi

			# Loading local router proxy TCP
			if [ -n "$node" ] && [ -z "$no_tcp_local_proxy" ]; then
				[ "$accept_icmp" = "1" ] && {
					fw_ipt $ipt_n -A OUTPUT $(dst $IPSET_DIRECT !) -p icmp -j PSW2_OUTPUT
					fw_ipt $ipt_n -A PSW2_OUTPUT -p icmp -d $FAKE_IP $(REDIRECT)
					add_shunt_t_rule "${shunt_list4}" "$ipt_n -A PSW2_OUTPUT -p icmp" "$(REDIRECT)"
					fw_ipt $ipt_n -A PSW2_OUTPUT -p icmp $(REDIRECT)
				}

				[ "$accept_icmpv6" = "1" ] && {
					fw_ipt $ip6t_n -A OUTPUT $(dst $IPSET_DIRECT6 !) -p ipv6-icmp -j PSW2_OUTPUT
					fw_ipt $ip6t_n -A PSW2_OUTPUT -p ipv6-icmp -d $FAKE_IP_6 $(REDIRECT)
					add_shunt_t_rule "${shunt_list6}" "$ip6t_n -A PSW2_OUTPUT -p ipv6-icmp" "$(REDIRECT)"
					fw_ipt $ip6t_n -A PSW2_OUTPUT -p ipv6-icmp $(REDIRECT)
				}

				msg2="${msg}$(i18n "Use the %s node [%s]" "TCP" "${node_remarks}")"
				if [ -n "${is_tproxy}" ]; then
					msg2="${msg2}(TPROXY:${redir_port})"
					ipt_j="-j PSW2_RULE"
				else
					msg2="${msg2}(REDIRECT:${redir_port})"
					ipt_j="$(REDIRECT $redir_port)"
				fi

				fw_ipt $ipt_tmp -A PSW2_OUTPUT -p tcp -d $FAKE_IP ${ipt_j}
				add_shunt_t_rule "${shunt_list4}" "$ipt_tmp -A PSW2_OUTPUT -p tcp" "${ipt_j}" $tcp_redir_ports
				add_port_rules "$ipt_tmp -A PSW2_OUTPUT -p tcp" $tcp_redir_ports "${ipt_j}"
				[ -z "${is_tproxy}" ] && fw_ipt $ipt_n -A OUTPUT $(dst $IPSET_DIRECT !) -p tcp -j PSW2_OUTPUT
				[ -n "${is_tproxy}" ] && {
					fw_ipt $ipt_m -A PSW2 $(comment "${comment_l}") -p tcp -i lo $(REDIRECT $redir_port TPROXY)
					fw_ipt $ipt_m -A PSW2 $(comment "${comment_l}") -p tcp -i lo -j RETURN
					insert_rule_before "$ipt_m" "OUTPUT" "mwan3" "$(comment mangle-OUTPUT-PSW2) $(dst $IPSET_DIRECT !) -p tcp -j PSW2_OUTPUT"
				}

				[ "$PROXY_IPV6" == "1" ] && {
					fw_ipt $ip6t_m -A PSW2_OUTPUT -p tcp -d $FAKE_IP_6 -j PSW2_RULE
					add_shunt_t_rule "${shunt_list6}" "$ip6t_m -A PSW2_OUTPUT -p tcp" "-j PSW2_RULE" $tcp_redir_ports
					add_port_rules "$ip6t_m -A PSW2_OUTPUT -p tcp" $tcp_redir_ports "-j PSW2_RULE"
					fw_ipt $ip6t_m -A PSW2 $(comment "${comment_l}") -p tcp -i lo $(REDIRECT $redir_port TPROXY)
					fw_ipt $ip6t_m -A PSW2 $(comment "${comment_l}") -p tcp -i lo -j RETURN
					insert_rule_before "$ip6t_m" "OUTPUT" "mwan3" "$(comment mangle-OUTPUT-PSW2) $(dst $IPSET_DIRECT6 !) -p tcp -j PSW2_OUTPUT"
				}

				[ -d "${TMP_IFACE_PATH}" ] && {
					for iface in $(ls ${TMP_IFACE_PATH}); do
						fw_ipt $ipt_n -A PSW2_OUTPUT -o $iface -p tcp -j RETURN
						fw_ipt $ipt_m -A PSW2_OUTPUT -o $iface -p tcp -j RETURN
					done
				}
				log 2 "${msg2}"
			fi

			# Loading local router proxy UDP
			if [ -n "$node" ] && [ -z "$no_udp_local_proxy" ]; then
				msg2="${msg}$(i18n "Use the %s node [%s]" "UDP" "${node_remarks}")(TPROXY:${redir_port})"
				fw_ipt $ipt_m -A PSW2_OUTPUT -p udp -d $FAKE_IP -j PSW2_RULE
				add_shunt_t_rule "${shunt_list4}" "$ipt_m -A PSW2_OUTPUT -p udp" "-j PSW2_RULE" $udp_redir_ports
				add_port_rules "$ipt_m -A PSW2_OUTPUT -p udp" $udp_redir_ports "-j PSW2_RULE"
				fw_ipt $ipt_m -A PSW2 $(comment "${comment_l}") -p udp -i lo $(REDIRECT $redir_port TPROXY)
				fw_ipt $ipt_m -A PSW2 $(comment "${comment_l}") -p udp -i lo -j RETURN
				insert_rule_before "$ipt_m" "OUTPUT" "mwan3" "$(comment mangle-OUTPUT-PSW2) $(dst $IPSET_DIRECT !) -p udp -j PSW2_OUTPUT"

				[ "$PROXY_IPV6" == "1" ] && {
					fw_ipt $ip6t_m -A PSW2_OUTPUT -p udp -d $FAKE_IP_6 -j PSW2_RULE
					add_shunt_t_rule "${shunt_list6}" "$ip6t_m -A PSW2_OUTPUT -p udp" "-j PSW2_RULE" $udp_redir_ports
					add_port_rules "$ip6t_m -A PSW2_OUTPUT -p udp" $udp_redir_ports "-j PSW2_RULE"
					fw_ipt $ip6t_m -A PSW2 $(comment "${comment_l}") -p udp -i lo $(REDIRECT $redir_port TPROXY)
					fw_ipt $ip6t_m -A PSW2 $(comment "${comment_l}") -p udp -i lo -j RETURN
					insert_rule_before "$ip6t_m" "OUTPUT" "mwan3" "$(comment mangle-OUTPUT-PSW2) $(dst $IPSET_DIRECT6 !) -p udp -j PSW2_OUTPUT"
				}

				[ -d "${TMP_IFACE_PATH}" ] && {
					for iface in $(ls ${TMP_IFACE_PATH}); do
						fw_ipt $ipt_n -A PSW2_OUTPUT -o $iface -p udp -j RETURN
						fw_ipt $ipt_m -A PSW2_OUTPUT -o $iface -p udp -j RETURN
					done
				}

				log 2 "${msg2}"
			fi

			fw_ipt $ipt_m -I OUTPUT $(comment "mangle-OUTPUT-PSW2") -o lo -j RETURN
			insert_rule_before "$ipt_m" "OUTPUT" "mwan3" "$(comment mangle-OUTPUT-PSW2) -m mark --mark ${FWMARK} -j RETURN"

			fw_ipt $ip6t_m -I OUTPUT $(comment "mangle-OUTPUT-PSW2") -o lo -j RETURN
			insert_rule_before "$ip6t_m" "OUTPUT" "mwan3" "$(comment mangle-OUTPUT-PSW2) -m mark --mark ${FWMARK} -j RETURN"

			unset msg msg2 comment_l
		}
		[ "${client_proxy}" = "1" ] && {
			msg1="$(i18n "[%s]," "${remarks}")"
			for i in $(cat ${TMP_ACL_PATH}/${sid}/source_list); do
				local _ipt_source _ipv4
				local msg
				if [ -n "${interface}" ]; then
					local gateway device
					network_get_gateway gateway "${interface}"
					network_get_device device "${interface}"
					# network_get_device returns empty for non-UP interfaces (e.g. auto='0').
					# Try ubus directly, then check if the name is a kernel device.
					[ -z "${device}" ] && device=$(ubus call "network.interface.${interface}" status 2>/dev/null | jsonfilter -e '@.device' 2>/dev/null)
					[ -z "${device}" ] && [ -d "/sys/class/net/${interface}" ] && device="${interface}"
					[ -z "${device}" ] && device="${interface}"
					_ipt_source="-i ${device} "
					msg=$(i18n "Source iface [%s]," "${device}")
				else
					msg=$(i18n "Source iface [%s]," $(i18n "All"))
				fi
				if [ -n "$(echo ${i} | grep '^iprange:')" ]; then
					_iprange=$(echo ${i} | sed 's#iprange:##g')
					_ipt_source=$(factor ${_iprange} "${_ipt_source}-m iprange --src-range")
					msg="${msg}$(i18n "IP range [%s]," "${_iprange}")"
					_ipv4="1"
					unset _iprange
				elif [ -n "$(echo ${i} | grep '^ipset:')" ]; then
					_ipset=$(echo ${i} | sed 's#ipset:##g')
					msg="${msg}IPset$(i18n "[%s]," "${_ipset}")"
					fw_ipset -q list ${_ipset} >/dev/null
					if [ $? -eq 0 ]; then
						_ipt_source="${_ipt_source}-m set --match-set ${_ipset} src"
					_ipv4="1"
						unset _ipset
					else
						log 2 "$(i18n "[%s]," "${remarks}")${msg}$(i18n "Does not exist, ignore.")"
						unset _ipset
						continue
					fi
				elif [ -n "$(echo ${i} | grep '^ip:')" ]; then
					_ip=$(echo ${i} | sed 's#ip:##g')
					_ipt_source=$(factor ${_ip} "${_ipt_source}-s")
					msg="${msg}IP$(i18n "[%s]," "${_ip}")"
					_ipv4="1"
					unset _ip
				elif [ -n "$(echo ${i} | grep '^mac:')" ]; then
					_mac=$(echo ${i} | sed 's#mac:##g')
					_ipt_source=$(factor ${_mac} "${_ipt_source}-m mac --mac-source")
					msg="${msg}MAC$(i18n "[%s]," "${_mac}")"
					unset _mac
				elif [ -n "$(echo ${i} | grep '^any')" ]; then
					msg="${msg}$(i18n "All device,")"
				else
					continue
				fi

				msg="${msg1}${msg}"

				[ -n "$tcp_no_redir_ports" ] && {
					if ! has_1_65535 "$tcp_no_redir_ports"; then
						[ "$_ipv4" != "1" ] && add_port_rules "$ip6t_m -A PSW2 $(comment "$remarks") ${_ipt_source} -p tcp" $tcp_no_redir_ports "-j RETURN" 2>/dev/null
						add_port_rules "$ipt_tmp -A PSW2 $(comment "$remarks") ${_ipt_source} -p tcp" $tcp_no_redir_ports "-j RETURN"
						log 2 "${msg}$(i18n "not proxy %s port [%s]" "TCP" "${tcp_no_redir_ports}")"
					else
						# It will return when it ends, so no extra rules are needed.
						no_tcp_proxy="1"
						log 2 "${msg}$(i18n "not proxy all %s" "TCP")"
					fi
				}

				[ -n "$udp_no_redir_ports" ] && {
					if ! has_1_65535 "$udp_no_redir_ports"; then
						[ "$_ipv4" != "1" ] && add_port_rules "$ip6t_m -A PSW2 $(comment "$remarks") ${_ipt_source} -p udp" $udp_no_redir_ports "-j RETURN" 2>/dev/null
						add_port_rules "$ipt_m -A PSW2 $(comment "$remarks") ${_ipt_source} -p udp" $udp_no_redir_ports "-j RETURN"
						log 2 "${msg}$(i18n "not proxy %s port [%s]" "UDP" "${udp_no_redir_ports}")"
					else
						# It will return when it ends, so no extra rules are needed.
						no_udp_proxy="1"
						log 2 "${msg}$(i18n "not proxy all %s" "UDP")"
					fi
				}

				if ([ -z "$no_tcp_proxy" ] || [ -z "$no_udp_proxy" ]) && [ -n "$dns_redirect_port" ]; then
					fw_ipt $ipt_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source} --dport 53 -j ACCEPT
					fw_ipt $ipt_m -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source} --dport 53 -j ACCEPT
					[ "$_ipv4" != "1" ] && fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source} --dport 53 -j ACCEPT 2>/dev/null
					[ "$_ipv4" != "1" ] && fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source} --dport 53 -j ACCEPT 2>/dev/null
					fw_ipt $ipt_n -A PSW2_DNS $(comment "$remarks") -p udp ${_ipt_source} --dport 53 -j REDIRECT --to-ports $dns_redirect_port
					[ "$_ipv4" != "1" ] && fw_ipt $ip6t_n -A PSW2_DNS $(comment "$remarks") -p udp ${_ipt_source} --dport 53 -j REDIRECT --to-ports $dns_redirect_port 2>/dev/null
					fw_ipt $ipt_n -A PSW2_DNS $(comment "$remarks") -p tcp ${_ipt_source} --dport 53 -j REDIRECT --to-ports $dns_redirect_port
					[ "$_ipv4" != "1" ] && fw_ipt $ip6t_n -A PSW2_DNS $(comment "$remarks") -p tcp ${_ipt_source} --dport 53 -j REDIRECT --to-ports $dns_redirect_port 2>/dev/null
					log 2 "${msg}$(i18n "DNS will redirected to the dedicated DNS server [%s]." "${dns_redirect_port}")"
				else
					fw_ipt $ipt_n -A PSW2_DNS $(comment "$remarks") -p udp ${_ipt_source} --dport 53 -j RETURN
					[ "$_ipv4" != "1" ] && fw_ipt $ip6t_n -A PSW2_DNS $(comment "$remarks") -p udp ${_ipt_source} --dport 53 -j RETURN 2>/dev/null
					fw_ipt $ipt_n -A PSW2_DNS $(comment "$remarks") -p tcp ${_ipt_source} --dport 53 -j RETURN
					[ "$_ipv4" != "1" ] && fw_ipt $ip6t_n -A PSW2_DNS $(comment "$remarks") -p tcp ${_ipt_source} --dport 53 -j RETURN 2>/dev/null
				fi

				[ -z "$no_tcp_proxy" ] && [ -n "$redir_port" ] && {
					msg2="${msg}$(i18n "Use the %s node [%s]" "TCP" "${node_remarks}")"
					if [ -n "${is_tproxy}" ]; then
						msg2="${msg2}(TPROXY:${redir_port})"
						ipt_j="-j PSW2_RULE"
					else
						msg2="${msg2}(REDIRECT:${redir_port})"
						ipt_j="$(REDIRECT $redir_port)"
					fi

					[ "$accept_icmp" = "1" ] && {
						fw_ipt $ipt_n -A PSW2 $(comment "$remarks") -p icmp ${_ipt_source} -d $FAKE_IP $(REDIRECT)
						add_shunt_t_rule "${shunt_list4}" "$ipt_n -A PSW2 $(comment "$remarks") -p icmp ${_ipt_source}" "$(REDIRECT)"
						fw_ipt $ipt_n -A PSW2 $(comment "$remarks") -p icmp ${_ipt_source} $(REDIRECT)
					}

					[ "$accept_icmpv6" = "1" ] && [ "$PROXY_IPV6" == "1" ] && [ "$_ipv4" != "1" ] && {
						fw_ipt $ip6t_n -A PSW2 $(comment "$remarks") -p ipv6-icmp ${_ipt_source} -d $FAKE_IP_6 $(REDIRECT) 2>/dev/null
						add_shunt_t_rule "${shunt_list6}" "$ip6t_n -A PSW2 $(comment "$remarks") -p ipv6-icmp ${_ipt_source}" "$(REDIRECT)" 2>/dev/null
						fw_ipt $ip6t_n -A PSW2 $(comment "$remarks") -p ipv6-icmp ${_ipt_source} $(REDIRECT) 2>/dev/null
					}

					fw_ipt $ipt_tmp -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source} -d $FAKE_IP ${ipt_j}
					add_shunt_t_rule "${shunt_list4}" "$ipt_tmp -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source}" "${ipt_j}" $tcp_redir_ports
					add_port_rules "$ipt_tmp -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source}" $tcp_redir_ports "${ipt_j}"
					[ -n "${is_tproxy}" ] && fw_ipt $ipt_m -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source} $(REDIRECT $redir_port TPROXY)

					[ "$PROXY_IPV6" == "1" ] && [ "$_ipv4" != "1" ] && {
						fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source} -d $FAKE_IP_6 -j PSW2_RULE 2>/dev/null
						add_shunt_t_rule "${shunt_list6}" "$ip6t_m -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source}" "${ipt_j}" $tcp_redir_ports 2>/dev/null
						add_port_rules "$ip6t_m -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source}" $tcp_redir_ports "-j PSW2_RULE" 2>/dev/null
						fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") -p tcp ${_ipt_source} $(REDIRECT $redir_port TPROXY) 2>/dev/null
					}
					log 2 "${msg2}"
				}
				fw_ipt $ipt_tmp -A PSW2 $(comment "$remarks") ${_ipt_source} -p tcp -j RETURN
				[ "$_ipv4" != "1" ] && fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") ${_ipt_source} -p tcp -j RETURN 2>/dev/null

				[ -z "$no_udp_proxy" ] && [ -n "$redir_port" ] && {
					msg2="${msg}$(i18n "Use the %s node [%s]" "UDP" "${node_remarks}")(TPROXY:${redir_port})"

					fw_ipt $ipt_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source} -d $FAKE_IP -j PSW2_RULE
					add_shunt_t_rule "${shunt_list4}" "$ipt_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source}" "-j PSW2_RULE" $udp_redir_ports
					add_port_rules "$ipt_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source}" $udp_redir_ports "-j PSW2_RULE"
					fw_ipt $ipt_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source} $(REDIRECT $redir_port TPROXY)

					[ "$PROXY_IPV6" == "1" ] && [ "$_ipv4" != "1" ] && {
						fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source} -d $FAKE_IP_6 -j PSW2_RULE 2>/dev/null
						add_shunt_t_rule "${shunt_list6}" "$ip6t_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source}" "-j PSW2_RULE" $udp_redir_ports 2>/dev/null
						add_port_rules "$ip6t_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source}" $udp_redir_ports "-j PSW2_RULE" 2>/dev/null
						fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") -p udp ${_ipt_source} $(REDIRECT $redir_port TPROXY) 2>/dev/null
					}
					log 2 "${msg2}"
				}
				fw_ipt $ipt_m -A PSW2 $(comment "$remarks") ${_ipt_source} -p udp -j RETURN
				[ "$_ipv4" != "1" ] && fw_ipt $ip6t_m -A PSW2 $(comment "$remarks") ${_ipt_source} -p udp -j RETURN 2>/dev/null
				unset ipt_j _ipt_source msg msg2 _ipv4 no_tcp_proxy no_udp_proxy
			done
			unset msg1
		}
		unset dns_redirect_port ipt_tmp
		unset flag remarks interface tcp_no_redir_ports udp_no_redir_ports tcp_redir_ports udp_redir_ports
		unset client_proxy local_proxy node use node_remarks redir_port
	done
}

filter_haproxy() {
	[ "$(config_n_get @global_haproxy[0] balancing_enable 0)" != "1" ] && return 0
	for item in $(uci show $CONFIG | grep ".lbss=" | cut -d "'" -f 2); do
		local ip=$(get_host_ip ipv4 $(echo $item | awk -F ":" '{print $1}') 1)
		[ -n "$ip" ] && fw_ipset -! -q add $IPSET_VPS $ip
	done
	log_i18n 1 "Add node to the load balancer is directly connected to %s[%s]." "ipset" "${IPSET_VPS}"
}

filter_vpsip() {
	local ipv4_addrs=$(uci show $CONFIG | grep -E "(.address=|.download_address=)" | cut -d "'" -f 2 | grep -E "([0-9]{1,3}[\.]){3}[0-9]{1,3}" | grep -v "^127\.0\.0\.1$")
	[ -n "$ipv4_addrs" ] && {
		echo "$ipv4_addrs" | sed -e "/^$/d" | sed -e "s/^/add $IPSET_VPS &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
		log 1 "$(i18n "Add all %s nodes to %s[%s] direct connection complete." "IPv4" "ipset" "${IPSET_VPS}")"
	}
	local ipv6_addrs=$(uci show $CONFIG | grep -E "(.address=|.download_address=)" | cut -d "'" -f 2 | grep -E "([A-Fa-f0-9]{1,4}::?){1,7}[A-Fa-f0-9]{1,4}")
	[ -n "$ipv6_addrs" ] && {
		echo "$ipv6_addrs" | sed -e "/^$/d" | sed -e "s/^/add $IPSET_VPS6 &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
		log 1 "$(i18n "Add all %s nodes to %s[%s] direct connection complete." "IPv6" "ipset" "${IPSET_VPS6}")"
	}
	return 0
}

filter_server_port() {
	local address=${1}
	local port=${2}
	local stream=${3}
	stream=$(echo ${3} | tr 'A-Z' 'a-z')
	local _is_tproxy ipt_tmp literal_family="" family destination listing _ipt
	ipt_tmp=$ipt_n
	_is_tproxy=${is_tproxy}
	[ "$stream" == "udp" ] && _is_tproxy="TPROXY"
	[ -n "${_is_tproxy}" ] && ipt_tmp=$ipt_m

	case "$address" in
		*:*) literal_family=6 ;;
		*) printf '%s\n' "$address" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}$' && literal_family=4 ;;
	esac
	for family in 4 6; do
		[ -z "$literal_family" ] || [ "$family" = "$literal_family" ] || continue
		destination=$address
		if [ -z "$literal_family" ]; then
			destination=$(get_host_ip "ipv${family}" "$address" 1)
			[ -n "$destination" ] || continue
		fi
		_ipt=$ipt_tmp
		[ "$family" = 6 ] && _ipt=$ip6t_m
		listing=$(fw_ipt $_ipt -n -L PSW2_OUTPUT) || return 1
		if ! printf '%s\n' "$listing" | grep -Fq -- "${address}:${port}"; then
			fw_ipt $_ipt -I PSW2_OUTPUT $(comment "${address}:${port}") -p $stream -d "$destination" --dport $port -j RETURN 2>/dev/null || return 1
		fi
	done
	return 0
}

filter_node() {
	local node=${1}
	local stream=${2}
	if [ -n "$node" ]; then
		local address=$(config_n_get $node address)
		local port=$(config_n_get $node port)
		[ -z "$address" ] && [ -z "$port" ] && {
			return 1
		}
		filter_server_port $address $port $stream
		filter_server_port $address $port $stream
	fi
}

filter_direct_node_list() {
	[ ! -s "$TMP_PATH/direct_node_list" ] && return 0
	for _node_id in $(cat $TMP_PATH/direct_node_list | awk '!seen[$0]++'); do
		filter_node "$_node_id" TCP
		filter_node "$_node_id" UDP
		unset _node_id
	done
}

update_wan_sets() {
	[ -z "$(command -v get_wan_ips)" ] && . "$UTILS_PATH"

	(
		flock -x 9 || exit 1

		local WAN_IP=$(get_wan_ips ip4)
		[ -n "$WAN_IP" ] && {
			# fw_ipset -F "$IPSET_WAN"
			for wan_ip in $WAN_IP; do
				fw_ipset -! add "$IPSET_WAN" "$wan_ip"
			done
		}

		local WAN6_IP=$(get_wan_ips ip6)
		[ -n "$WAN6_IP" ] && {
			# fw_ipset -F "$IPSET_WAN6"
			for wan6_ip in $WAN6_IP; do
				fw_ipset -! add "$IPSET_WAN6" "$wan6_ip"
			done
		}
		return 0
	) 9>"${LOCK_PATH}/${CONFIG}_update_wan_sets.lock"
}

add_firewall_rule() {
	log_i18n 0 "Starting to load %s firewall rules..." "iptables"

	fw_ipset -! create $IPSET_LOCAL nethash maxelem 1048576
	fw_ipset -! create $IPSET_DIRECT nethash maxelem 1048576
	fw_ipset -! create $IPSET_VPS iphash maxelem 1048576
	fw_ipset -! create $IPSET_WAN nethash maxelem 1048576

	fw_ipset -! create $IPSET_LOCAL6 nethash family inet6 maxelem 1048576
	fw_ipset -! create $IPSET_DIRECT6 nethash family inet6 maxelem 1048576
	fw_ipset -! create $IPSET_VPS6 iphash family inet6 maxelem 1048576
	fw_ipset -! create $IPSET_WAN6 nethash family inet6 maxelem 1048576

	get_local_ips ip4 | sed "s/^/add $IPSET_LOCAL /" | fw_ipset -! -R
	get_local_ips ip6 | sed "s/^/add $IPSET_LOCAL6 /" | fw_ipset -! -R

	for ip in $(cat /usr/share/passwall2/direct_ip | tr -s "\r\n" "\n" | grep -v "^#" | sed -e "/^$/d"); do
		if [[ "$ip" == *::* ]]; then
			fw_ipset -! add $IPSET_DIRECT6 $ip
		elif [[ "$ip" == "geoip:"* ]]; then
			local _geoip_code=$(echo $ip | awk -F ':' '{print $2}')
			get_geoip $_geoip_code ipv4 | grep -E "(\.((2(5[0-5]|[0-4][0-9]))|[0-1]?[0-9]{1,2})){3}" | sed -e "s/^/add $IPSET_DIRECT &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
			get_geoip $_geoip_code ipv6 | grep -E "([A-Fa-f0-9]{1,4}::?){1,7}[A-Fa-f0-9]{1,4}" | sed -e "s/^/add $IPSET_DIRECT6 &/g" | awk '{print $0} END{print "COMMIT"}' | fw_ipset -! -R
		else
			fw_ipset -! add $IPSET_DIRECT $ip
		fi
	done

	# Ignore special IP ranges
	local lan_ifname lan_ip
	lan_ifname=$(uci -q -p /tmp/state get network.lan.ifname)
	[ -n "$lan_ifname" ] && {
		lan_ip=$(ip address show $lan_ifname | grep -w "inet" | awk '{print $2}')
		lan_ip6=$(ip address show $lan_ifname | grep -w "inet6" | awk '{print $2}')
		#log_i18n 1 "local network segments (%s) direct connection: %s" "IPv4" "${lan_ip}"
		#log_i18n 1 "local network segments (%s) direct connection: %s" "IPv6" "${lan_ip6}"

		[ -n "$lan_ip" ] && fw_ipset -! -R <<-EOF
			$(echo $lan_ip | sed -e "s/ /\n/g" | sed -e "s/^/add $IPSET_DIRECT /")
		EOF

		[ -n "$lan_ip6" ] && fw_ipset -! -R <<-EOF
			$(echo $lan_ip6 | sed -e "s/ /\n/g" | sed -e "s/^/add $IPSET_DIRECT6 /")
		EOF
	}

	update_wan_sets || return 1
	fw_result || return 1

	[ -n "$ISP_DNS" ] && {
		for ispip in $ISP_DNS; do
			fw_ipset -! add $IPSET_DIRECT $ispip
			log_i18n 1 "$(i18n "Add ISP %s DNS to the whitelist: %s" "IPv4" "${ispip}")"
		done
	}

	[ -n "$ISP_DNS6" ] && {
		for ispip6 in $ISP_DNS6; do
			fw_ipset -! add $IPSET_DIRECT6 $ispip6
			log_i18n 1 "$(i18n "Add ISP %s DNS to the whitelist: %s" "IPv6" "${ispip6}")"
		done
	}

	fw_result || return 1

	# Filter all node IPs
	fw_background filter_vpsip > /dev/null 2>&1 &
	FW_JOB_PIDS="$FW_JOB_PIDS $!"
	fw_background filter_haproxy > /dev/null 2>&1 &
	FW_JOB_PIDS="$FW_JOB_PIDS $!"

	accept_icmp=$(config_n_get @global_forwarding[0] accept_icmp 0)
	accept_icmpv6=$(config_n_get @global_forwarding[0] accept_icmpv6 0)

	if [ "${TCP_PROXY_WAY}" = "redirect" ]; then
		unset is_tproxy
	elif [ "${TCP_PROXY_WAY}" = "tproxy" ]; then
		is_tproxy="TPROXY"
	fi

	if [ -z "${is_tproxy}" ] || [ "$accept_icmp" = "1" ]; then
		IPT_N=1
	fi

	if [ -z "${is_tproxy}" ] || [ "$accept_icmpv6" = "1" ]; then
		IP6T_N=1
	fi

	fw_ipt $ipt_n -N PSW2
	fw_ipt $ipt_n -A PSW2 $(dst $IPSET_VPS) -j RETURN
	fw_ipt $ipt_n -A PSW2 $(comment "WAN_IP_RETURN") $(dst $IPSET_WAN) -j RETURN

	[ "$accept_icmp" = "1" ] && insert_rule_after "$ipt_n" "PREROUTING" "prerouting_rule" "$(dst $IPSET_DIRECT !) -p icmp -j PSW2"
	[ -z "${is_tproxy}" ] && insert_rule_after "$ipt_n" "PREROUTING" "prerouting_rule" "$(dst $IPSET_DIRECT !) -p tcp -j PSW2"

	fw_ipt $ipt_n -N PSW2_OUTPUT
	fw_ipt $ipt_n -A PSW2_OUTPUT $(dst $IPSET_VPS) -j RETURN
	fw_ipt $ipt_n -A PSW2_OUTPUT -m mark --mark 0xff/0xff -j RETURN

	fw_ipt $ipt_n -N PSW2_DNS
	if [ $(config_n_get @global[0] dns_redirect "1") = "0" ]; then
		#Only hijack when dest address is local IP
		fw_ipt $ipt_n -I PREROUTING -m set --match-set $IPSET_DIRECT src $(dst $IPSET_LOCAL) -j PSW2_DNS
	else
		fw_ipt $ipt_n -I PREROUTING -m set --match-set $IPSET_DIRECT src -j PSW2_DNS
	fi

	fw_ipt $ipt_m -N PSW2_RULE
	fw_ipt $ipt_m -A PSW2_RULE -j CONNMARK --restore-mark
	fw_ipt $ipt_m -A PSW2_RULE -m mark --mark ${FWMARK} -j RETURN
	fw_ipt $ipt_m -A PSW2_RULE -p tcp -m tcp --syn -j MARK --set-xmark ${FWMARK}
	fw_ipt $ipt_m -A PSW2_RULE -p udp -m conntrack --ctstate NEW,RELATED -j MARK --set-xmark ${FWMARK}
	fw_ipt $ipt_m -A PSW2_RULE -j CONNMARK --save-mark

	fw_ipt $ipt_m -N PSW2
	# Socket Only TCP, UDP Invalid.
	fw_ipt $ipt_m -A PSW2 -p tcp -m socket --transparent -j MARK --set-mark ${FWMARK}
	fw_ipt $ipt_m -A PSW2 -p tcp -m socket --transparent -j ACCEPT
	fw_ipt $ipt_m -A PSW2 $(dst $IPSET_VPS) -j RETURN
	fw_ipt $ipt_m -A PSW2 $(comment "WAN_IP_RETURN") $(dst $IPSET_WAN) -j RETURN
	fw_ipt $ipt_m -A PSW2 -m conntrack --ctdir REPLY -j RETURN

	insert_rule_before "$ipt_m" "PREROUTING" "mwan3" "$(dst $IPSET_DIRECT !) -j PSW2"

	fw_ipt $ipt_m -N PSW2_OUTPUT
	fw_ipt $ipt_m -A PSW2_OUTPUT $(dst $IPSET_VPS) -j RETURN
	fw_ipt $ipt_m -A PSW2_OUTPUT -m conntrack --ctdir REPLY -j RETURN
	fw_ipt $ipt_m -A PSW2_OUTPUT -m mark --mark 0xff/0xff -j RETURN

	fw_ip rule add fwmark ${FWMARK} table 999 priority 999
	fw_ip route add local 0.0.0.0/0 dev lo table 999

	[ "$accept_icmpv6" = "1" ] && {
		fw_ipt $ip6t_n -N PSW2
		fw_ipt $ip6t_n -A PSW2 $(dst $IPSET_VPS6) -j RETURN
		fw_ipt $ip6t_n -A PREROUTING $(dst $IPSET_DIRECT6 !) -p ipv6-icmp -j PSW2

		fw_ipt $ip6t_n -N PSW2_OUTPUT
		fw_ipt $ip6t_n -A PSW2_OUTPUT $(dst $IPSET_VPS6) -j RETURN
		fw_ipt $ip6t_n -A PSW2_OUTPUT -m mark --mark 0xff/0xff -j RETURN
	}

	fw_ipt $ip6t_n -N PSW2_DNS
	if [ $(config_n_get @global[0] dns_redirect "1") = "0" ]; then
		#Only hijack when dest address is local IP
		fw_ipt $ip6t_n -I PREROUTING -m set --match-set $IPSET_DIRECT6 src $(dst $IPSET_LOCAL6) -j PSW2_DNS
	else
		fw_ipt $ip6t_n -I PREROUTING -m set --match-set $IPSET_DIRECT6 src -j PSW2_DNS
	fi

	fw_ipt $ip6t_m -N PSW2_RULE
	fw_ipt $ip6t_m -A PSW2_RULE -j CONNMARK --restore-mark
	fw_ipt $ip6t_m -A PSW2_RULE -m mark --mark ${FWMARK} -j RETURN
	fw_ipt $ip6t_m -A PSW2_RULE -p tcp -m tcp --syn -j MARK --set-xmark ${FWMARK}
	fw_ipt $ip6t_m -A PSW2_RULE -p udp -m conntrack --ctstate NEW,RELATED -j MARK --set-xmark ${FWMARK}
	fw_ipt $ip6t_m -A PSW2_RULE -j CONNMARK --save-mark

	fw_ipt $ip6t_m -N PSW2
	# Socket Only TCP, UDP Invalid.
	fw_ipt $ip6t_m -A PSW2 -p tcp -m socket --transparent -j MARK --set-mark ${FWMARK}
	fw_ipt $ip6t_m -A PSW2 -p tcp -m socket --transparent -j ACCEPT
	fw_ipt $ip6t_m -A PSW2 $(dst $IPSET_VPS6) -j RETURN
	fw_ipt $ip6t_m -A PSW2 $(comment "WAN6_IP_RETURN") $(dst $IPSET_WAN6) -j RETURN
	fw_ipt $ip6t_m -A PSW2 -m conntrack --ctdir REPLY -j RETURN

	insert_rule_before "$ip6t_m" "PREROUTING" "mwan3" "$(dst $IPSET_DIRECT6 !) -j PSW2"

	fw_ipt $ip6t_m -N PSW2_OUTPUT
	fw_ipt $ip6t_m -A PSW2_OUTPUT -m mark --mark 0xff/0xff -j RETURN
	fw_ipt $ip6t_m -A PSW2_OUTPUT $(dst $IPSET_VPS6) -j RETURN
	fw_ipt $ip6t_m -A PSW2_OUTPUT -m conntrack --ctdir REPLY -j RETURN

	[ -n "$RETURN_DNS" ] && {
		for _dns in $(echo $RETURN_DNS | tr ',' ' '); do
			local dns_address=$(echo $_dns | awk -F '#' '{print $1}')
			local dns_port=$(echo $_dns | awk -F '#' '{print $2}')
			local dns_proto=$(echo $_dns | awk -F '#' '{print $3}')
			dns_proto=${dns_proto:-udp}
			if [[ "$dns_address" == *::* ]]; then
				fw_ipt $ip6t_m -I PSW2_OUTPUT -p ${dns_proto} -d ${dns_address} --dport ${dns_port:-53} -j RETURN
				log_i18n 1 "$(i18n "Add direct DNS to %s: %s" "ip6tables" "[${dns_address}]:${dns_port:-53}")"
			else
				fw_ipt $ipt_m -I PSW2_OUTPUT -p ${dns_proto} -d ${dns_address} --dport ${dns_port:-53} -j RETURN
				log_i18n 1 "$(i18n "Add direct DNS to %s: %s" "iptables" "${dns_address}:${dns_port:-53}")"
			fi
		done
	}

	fw_ip -6 rule add fwmark ${FWMARK} table 999 priority 999
	fw_ip -6 route add local ::/0 dev lo table 999

	load_acl || return 1

	fw_background filter_direct_node_list > /dev/null 2>&1 &
	FW_JOB_PIDS="$FW_JOB_PIDS $!"

	[ -z "${IPT_N}" ] && {
		fw_delete_chains "$ipt_n" PSW2 PSW2_OUTPUT || return 1
	}
	[ -z "${IP6T_N}" ] && {
		fw_delete_chains "$ip6t_n" PSW2 PSW2_OUTPUT || return 1
	}

	local direct_ipt
	for direct_ipt in "$ipt_n" "$ipt_m" "$ip6t_n" "$ip6t_m"; do
		fw_ipt $direct_ipt -I OUTPUT $(comment "PSW2_DIRECT") -m owner --gid-owner $DIRECT_GID -j RETURN
	done

	fw_wait || return 1
	fw_result
}

del_firewall_rule() {
	local status=0
	fw_remove_rules || status=1
	fw_remove_policy || status=1
	return "$status"
}

flush_ipset() {
	local names name status=0
	names=$(fw_ipset list -name) || return 1
	for name in $names; do
		case "$name" in psw2_*) destroy_ipset "$name" || status=1 ;; esac
	done
	return "$status"
}

flush_include() {
	[ -n "$FWI" ] && printf '%s\n' '#!/bin/sh' > "$FWI"
}

fw_save_include() {
	local binary=$1 destination=$2 table raw
	: > "$destination" || return 1
	[ -n "$binary" ] || return 0
	for table in nat mangle; do
		# Respect the existing disabled IPv6-table branch.
		if [ "$binary" = "$ip6t" ]; then
			[ "$table" = nat ] && case "$ip6t_n" in eval\ *) continue ;; esac
			[ "$table" = mangle ] && case "$ip6t_m" in eval\ *) continue ;; esac
		fi
		raw="$TMP_PATH/.iptables-save-$table.$$"
		fw_ipt "$binary-save" -t "$table" > "$raw" || return 1
		fw_owned extract "$raw" >> "$destination" || return 1
		rm -f "$raw" || return 1
	done
}

gen_include() {
	fw_save_include "$ipt" "$TMP_PATH/PSW2_IPV4.rules" || return 1
	fw_save_include "$ip6t" "$TMP_PATH/PSW2_IPV6.rules" || return 1
	flush_include || return 1
	printf 'exec "%s" reload_rules "%s" "%s" "%s"\n' "$MY_PATH" "${accept_icmp:-0}" "${accept_icmpv6:-0}" "${is_tproxy:-}" >> "$FWI"
}

reload_rules() {
	local status=0 accept_icmp=$1 accept_icmpv6=$2 is_tproxy=$3
	case "$accept_icmp:$accept_icmpv6:$is_tproxy" in [01]:[01]:|[01]:[01]:TPROXY) ;; *) return 1 ;; esac
	fw_begin || return 1
	update_wan_sets || status=1
	fw_remove_rules || status=1
	if [ "$status" = 0 ]; then
		[ ! -s "$TMP_PATH/PSW2_IPV4.rules" ] || fw_ipt "$ipt-restore" -n < "$TMP_PATH/PSW2_IPV4.rules" || status=1
		[ ! -s "$TMP_PATH/PSW2_IPV6.rules" ] || fw_ipt "$ip6t-restore" -n < "$TMP_PATH/PSW2_IPV6.rules" || status=1
		fw_ipt $ipt_n -I OUTPUT $(comment "PSW2_DIRECT") -m owner --gid-owner $DIRECT_GID -j RETURN || status=1
		fw_ipt $ipt_m -I OUTPUT $(comment "PSW2_DIRECT") -m owner --gid-owner $DIRECT_GID -j RETURN || status=1
		fw_ipt $ip6t_n -I OUTPUT $(comment "PSW2_DIRECT") -m owner --gid-owner $DIRECT_GID -j RETURN || status=1
		fw_ipt $ip6t_m -I OUTPUT $(comment "PSW2_DIRECT") -m owner --gid-owner $DIRECT_GID -j RETURN || status=1
		if [ "$accept_icmp" = 1 ]; then insert_rule_after "$ipt_n" PREROUTING prerouting_rule "$(dst $IPSET_DIRECT !) -p icmp -j PSW2" || status=1; fi
		if [ -z "$is_tproxy" ]; then insert_rule_after "$ipt_n" PREROUTING prerouting_rule "$(dst $IPSET_DIRECT !) -p tcp -j PSW2" || status=1; fi
		insert_rule_before "$ipt_m" PREROUTING mwan3 "$(dst $IPSET_DIRECT !) -j PSW2" || status=1
		if [ "$accept_icmpv6" = 1 ]; then fw_ipt $ip6t_n -A PREROUTING $(dst $IPSET_DIRECT6 !) -p ipv6-icmp -j PSW2 || status=1; fi
		insert_rule_before "$ip6t_m" PREROUTING mwan3 "$(dst $IPSET_DIRECT6 !) -j PSW2" || status=1
	fi
	fw_end "$status"
}

get_ipt_bin() {
	echo $ipt
}

get_ip6t_bin() {
	echo $ip6t
}

start() {
	[ "$ENABLED_DEFAULT_ACL" = 0 ] && [ "$ENABLED_ACLS" = 0 ] && return 0
	local status=0
	fw_begin || return 1
	add_firewall_rule || status=1
	fw_wait || status=1
	fw_result || status=1
	if [ "$status" = 0 ]; then gen_include || status=1; fi
	fw_result || status=1
	[ "$status" != 0 ] || log_i18n 0 "%s firewall rules load complete!" "iptables"
	fw_end "$status"
}

stop() {
	[ -z "$(command -v log_i18n)" ] && . "$UTILS_PATH"
	local status=0
	fw_begin || return 1
	del_firewall_rule || status=1
	if [ "$(config_n_get @global[0] flush_set 0)" = 1 ]; then
		if flush_ipset; then
			uci -q delete ${CONFIG}.@global[0].flush_set || status=1
			uci -q commit ${CONFIG} || status=1
			rm -rf "$TMP_PATH2"/singbox* "$TMP_PATH2/geo_output" || status=1
		else
			status=1
		fi
	fi
	flush_include || status=1
	fw_result || status=1
	[ "$status" != 0 ] || log_i18n 0 "Delete %s rules is complete." "iptables"
	fw_end "$status"
}

arg1=$1
shift
case $arg1 in
RULE_LAST_INDEX)
	RULE_LAST_INDEX "$@"
	;;
insert_rule_before)
	fw_action insert_rule_before "$@"
	;;
insert_rule_after)
	fw_action insert_rule_after "$@"
	;;
get_ipt_bin)
	get_ipt_bin
	;;
get_ip6t_bin)
	get_ip6t_bin
	;;
filter_direct_node_list)
	fw_action filter_direct_node_list
	;;
update_wan_sets)
	fw_action update_wan_sets "$@"
	;;
reload_rules)
	reload_rules "$@"
	;;
stop)
	stop
	;;
start)
	start
	;;
*) ;;
esac
