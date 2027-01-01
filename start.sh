#!/usr/bin/env bash
# lanbridge launcher: checks dependencies, scans the LAN, lets you pick the
# targets and the route (VPN via SOCKS5, or plain forwarding), shows the plan
# and starts the interception.
# Any arguments are passed on to `lanbridge run`, e.g. `sudo bash ./start.sh -for 60s`.
#
# macOS / Linux: run from a terminal as `sudo bash ./start.sh` (on macOS zsh,
# call it through bash); the script also re-executes itself via sudo when run
# without root (BPF / AF_PACKET need root). On Windows use start.ps1 or start.cmd.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOCKS="127.0.0.1:10808"

say() { printf '%s\n' "$*"; }
hr() { printf '%s\n' "------------------------------------------------------------"; }

# Raw frames need root on macOS and Linux; on Windows Npcap may admit a normal
# user, so no sudo there (Git Bash / MSYS on Windows).
case "$(uname -s)" in
Linux | Darwin)
	if [ "$(id -u)" -ne 0 ]; then
		if command -v sudo >/dev/null 2>&1; then
			exec sudo -- bash "$0" "$@"
		fi
		say "Для перехвата кадров нужны права root: запустите скрипт через sudo."
		exit 1
	fi
	;;
esac

say "lanbridge — запуск"
hr
say "[1/4] Проверка зависимостей..."

find_binary() {
	local os candidates cand
	os="$(uname -s)"
	case "$os" in
	MINGW* | MSYS* | CYGWIN*) candidates=("bin/lanbridge.exe") ;;
	Darwin) candidates=("bin/lanbridge" "bin/lanbridge-darwin-$(uname -m | sed 's/x86_64/amd64/')") ;;
	*) candidates=("bin/lanbridge" "bin/lanbridge-linux-amd64") ;;
	esac
	for cand in "${candidates[@]}"; do
		if [ -x "$ROOT/$cand" ]; then
			BIN="$ROOT/$cand"
			return 0
		fi
	done
	return 1
}

if ! find_binary; then
	if command -v go >/dev/null 2>&1; then
		say "      бинарник не найден — собираю (go build)..."
		case "$(uname -s)" in
		MINGW* | MSYS* | CYGWIN*) out="bin/lanbridge.exe" ;;
		*) out="bin/lanbridge" ;;
		esac
		if ! (cd "$ROOT" && go build -tags with_utls -o "$out" ./cmd/lanbridge); then
			say "      не удалось собрать; выполните вручную: make build"
			exit 1
		fi
		find_binary || {
			say "      бинарник всё ещё не найден"
			exit 1
		}
	else
		say "      бинарник не найден ($ROOT/bin). Соберите его: make build (нужен Go 1.27.4+)"
		exit 1
	fi
fi
say "      бинарник: $BIN"

# `lanbridge info` checks Npcap (Windows), admin rights, finds the LAN and the
# gateway; on failure it prints what is wrong and exits with 3 (Npcap) or 4 (admin).
if ! INFO="$("$BIN" info 2>&1)"; then
	printf '%s\n' "$INFO" | sed 's/^/      /'
	say "      проверка не пройдена — исправьте то, что указано выше, и запустите снова"
	exit 1
fi
printf '%s\n' "$INFO" | sed 's/^/      /'
GW_IP="$(printf '%s\n' "$INFO" | awk '{for (i=1; i<NF; i++) if ($i=="gateway" && $(i+1) ~ /^[0-9]+\./) {print $(i+1); exit}}')"
GW_MAC="$(printf '%s\n' "$INFO" | awk '{for (i=1; i<NF; i++) if ($i=="gateway" && $(i+2)=="at" && length($(i+3))==17 && $(i+3) ~ /^[0-9a-f][0-9a-f]:[0-9a-f:]+$/) {print $(i+3); exit}}')"

say ""
say "[2/4] Сканирую локальную сеть (ARP-опрос, ~2 с)..."
if ! DEVICES="$("$BIN" devices 2>/dev/null)"; then
	say "      не удалось просканировать сеть (см. сообщение lanbridge выше)"
	exit 1
fi
IPS=()
MACS=()
while read -r ip mac _; do
	[ -n "$ip" ] || continue
	case "$ip" in
	*[!0-9.]*) continue ;;
	esac
	# The gateway can never be a target: everything it sends is not routed
	# through it by anyone else.
	if [ "$ip" = "$GW_IP" ] || { [ -n "$GW_MAC" ] && [ "$mac" = "$GW_MAC" ]; }; then
		continue
	fi
	IPS+=("$ip")
	MACS+=("$mac")
done < <(printf '%s\n' "$DEVICES" | awk '$1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ {print $1, $2}')
N=${#IPS[@]}
if [ "$N" -eq 0 ]; then
	say "      в сети не найдено ни одного устройства (кроме шлюза и этого компьютера)"
	exit 1
fi
say "      найдено устройств: $N"
say ""
say "   №  IPv4-адрес        MAC"
for i in "${!IPS[@]}"; do
	printf "%4d  %-15s  %s\n" $((i + 1)) "${IPS[$i]}" "${MACS[$i]}"
done

say ""
say "[3/4] Выберите цель (цели):"
say "      номер (например 2), несколько через запятую (1,3) или 'all' — все устройства"
TARGETS=()
while [ "${#TARGETS[@]}" -eq 0 ]; do
	printf "> "
	if ! read -r choice; then
		say ""
		say "ввод завершён; отмена"
		exit 1
	fi
	choice="$(printf '%s' "$choice" | tr -d ' \t\r')"
	case "$choice" in
	"") continue ;;
	all | ALL | a | A | все | весь) TARGETS=("${IPS[@]}") ;;
	*)
		for tok in $(printf '%s' "$choice" | tr ',' ' '); do
			case "$tok" in
			*[!0-9]*)
				say "      '$tok' — не номер; введите номер, список номеров или 'all'"
				TARGETS=()
				break
				;;
			esac
			if [ "$tok" -lt 1 ] || [ "$tok" -gt "$N" ]; then
				say "      нет устройства №$tok (есть 1..$N)"
				TARGETS=()
				break
			fi
			TARGETS+=("${IPS[$((tok - 1))]}")
		done
		if [ "${#TARGETS[@]}" -gt 1 ]; then
			uniq=()
			for t in "${TARGETS[@]}"; do
				case " ${uniq[*]} " in
				*" $t "*) ;;
				*) uniq+=("$t") ;;
				esac
			done
			TARGETS=("${uniq[@]}")
		fi
		;;
	esac
done
say "      выбрано: ${TARGETS[*]}"

say ""
say "[4/4] Как проксировать трафик?"
say "  1) через VPN — локальный SOCKS5 $SOCKS (v2rayN / sing-box и т.п.)  [по умолчанию]"
say "  2) через VPN — встроенный sing-box по VLESS-ссылке (vless://...), v2rayN не нужен"
say "  3) без VPN — только пересылка на реальный шлюз (проверка связности)"
MODE=vpn
VLESS_URL=""
while :; do
	printf "Выбор [1]: "
	if ! read -r mchoice; then
		exit 1
	fi
	mchoice="$(printf '%s' "$mchoice" | tr -d ' \t\r')"
	case "$mchoice" in
	"" | 1 | vpn | VPN | впн) MODE=vpn && break ;;
	2 | vless | VLESS | влэсс) MODE=vpn && VLESS=1 && break ;;
	3 | forward | FORWARD | без) MODE=forward && break ;;
	*) say "      введите 1, 2 или 3" ;;
	esac
done

if [ -n "$VLESS" ]; then
	while :; do
		printf "VLESS-ссылка (vless://...): "
		if ! read -r VLESS_URL; then
			exit 1
		fi
		VLESS_URL="$(printf '%s' "$VLESS_URL" | tr -d '\r')"
		case "$VLESS_URL" in
		vless://*) break ;;
		"") say "      ссылка пустая" ;;
		*) say "      ссылка должна начинаться с vless://" ;;
		esac
	done
elif [ "$MODE" = vpn ]; then
	host="${SOCKS%:*}"
	port="${SOCKS##*:}"
	if ! (exec 3<>"/dev/tcp/$host/$port") 2>/dev/null; then
		say "      SOCKS5-прокси $SOCKS не отвечает."
		say "      Запустите VPN-клиент (v2rayN с включённым локальным SOCKS-входом) или выберите пункт 2 (встроенный sing-box) и попробуйте снова."
		exit 1
	fi
	say "      прокси $SOCKS отвечает"
fi

TARGET_ARGS=()
for ip in "${TARGETS[@]}"; do TARGET_ARGS+=(-target "$ip"); done
MODE_ARGS=(-mode "$MODE")
if [ "$MODE" = vpn ]; then
	if [ -n "$VLESS" ]; then MODE_ARGS+=(-vless "$VLESS_URL"); else MODE_ARGS+=(-socks "$SOCKS"); fi
fi

say ""
say "План запуска:"
hr
if ! "$BIN" run "${TARGET_ARGS[@]}" "${MODE_ARGS[@]}" -dry-run "$@"; then
	say "не удалось подготовить запуск"
	exit 1
fi
hr
printf "Запустить перехват? [Y/n]: "
if ! read -r yn; then yn=n; fi
case "$yn" in
"" | y | Y | yes | Yes | д | Д | да | Да) ;;
*)
	say "Отменено."
	exit 0
	;;
esac

say "Запускаю... Остановить — Ctrl+C (кэши целей будут восстановлены)."
hr
"$BIN" run "${TARGET_ARGS[@]}" "${MODE_ARGS[@]}" "$@"
rc=$?
say ""
if [ "$rc" -eq 0 ]; then
	say "Готово: перехват остановлен, кэши целей восстановлены."
else
	say "lanbridge завершился с кодом $rc"
fi
exit "$rc"
