#!/usr/bin/ash
# No mode means Omarchy requested console fallback. Return control to encrypt.
run=/run/omarchy-splash
case "$1" in
 recovery) exec /usr/bin/timeout -k 2 90 /usr/bin/keyboot-bridge recovery - ;;
 pin-*|scan|present) ;;
 *) exit 45 ;;
esac
[ ! -d "$run/keyboot-try-3" ] || exit 46
rows=$(/usr/bin/timeout -k 1 4 /usr/bin/fido2-token -L </dev/null 2>/dev/null) || exit 19
case "$rows" in
  '') exit 12 ;;
  *'
'*) exit 13 ;;
esac
node=${rows%%:*}
case "$node" in /dev/hidraw[0-9]*) ;; *) exit 15 ;; esac
[ -c "$node" ] || exit 15
[ "$1" != present ] || exit 0
if [ "$1" = scan ]; then
    exec /usr/bin/timeout -k 1 6 /usr/bin/keyboot-bridge scan "$node" </dev/null
fi
account=$(/usr/bin/timeout -k 2 60 /usr/bin/keyboot-bridge pin "$node" "${1#pin-}") || {
    code=$?
    case "$code" in 14|46|47|48) exit "$code" ;; esac
    [ ! -d "$run/keyboot-try-3" ] || exit 46
    exit 23
}
user=${account% *}
token=${account##* }
case "$user" in ''|*[!a-z0-9_-]*) exit 22 ;; esac
case "$token" in ''|*[!0-9]*) exit 22 ;; esac
umask 077
mkdir /run/keyboot-match || exit 22
printf '%s\n' "$account" >/run/keyboot-match/account || exit 22
exit 0
