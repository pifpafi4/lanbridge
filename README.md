# lanbridge

**Route chosen devices of your home LAN through this computer** — where a VPN
runs — without touching the router or the devices. The computer tells the
selected devices, by ARP (IPv4) and NDP (IPv6), that the gateway lives at its
MAC; from then on their traffic passes through it and into the VPN.

Russian description below.

> Status: **phase 1 (beta)** — the raw-frame layer, the ARP/NDP spoof engine,
> the dual-stack VPN relay (userland IPv4 and IPv6 TCP/UDP stack → SOCKS5 of a
> local VPN client or of the embedded sing-box client started from a `vless://`
> link), DNS interception and the CLI work on **Windows** (tested live: a
> OnePlus phone browsed through v2rayN, saw the proxy's exit IP, its Instagram
> traffic over IPv6 was relayed too, and the embedded sing-box client connected
> to a REALITY VLESS server) and on **macOS** (BPF, tested on a MacBook M1).
> Linux is cross-compiled and not yet run there. `-mode forward` keeps the
> phase-0 L2 forwarding for a quick connectivity check without a VPN.

## How it works

```
phone ──"who is the gateway?"──▶ lanbridge: "the gateway is at my MAC"   (every 2 s and on every request)
phone ──IPv4/IPv6 frames to my MAC──▶ lanbridge ──▶ userland TCP/IP stack (gVisor netstack, IPv4 + IPv6) ──▶ SOCKS5 127.0.0.1:10808 (v2rayN) ──▶ VPN
                                                │                                        or embedded sing-box (vless:// link, -vless)
                                                ├── DNS (port 53 over IPv4 or IPv6, UDP/TCP): answered by the relay through the proxy
                                                ├── LAN destinations (IPv4) and the gateway: dialled directly, not through the VPN
                                                └── IPv6: tunnelled like IPv4; -ipv6 block drops it, -ipv6 bypass sends it to the real router
router and all other devices: untouched
```

* Only the **targets'** view of the gateway is changed. The gateway itself is never spoofed.
* A device that is busy downloading keeps its gateway entry *reachable* and then
  ignores stray replies/announcements with another MAC. lanbridge therefore
  also asks the device, as the gateway/router, for its own address: Linux/Android
  refresh the entry while answering, and the answer arriving at lanbridge proves
  the spoof holds (`holds: arp … ndp …` in the statistics). This works for IPv4
  (ARP request) and IPv6 (neighbor solicitation from the router's link-local
  address) alike.
* On stop (Ctrl+C) the targets' caches are restored with honest ARP replies / NDP advertisements.
* TLS is never decrypted or tampered with; the program works on frames, not on content.

### The VPN relay (`-mode vpn`, default)

* Intercepted IPv4 **and IPv6** packets are fed into a userland TCP/IP stack.
  Each TCP connection becomes a SOCKS5 `CONNECT` to the VPN client's local
  SOCKS5 (v2rayN's sing-box inbound at `127.0.0.1:10808`), each UDP flow becomes
  a SOCKS5 `UDP ASSOCIATE`; IPv6 destinations are passed as IPv6 literals or as
  the domain name.
* **Domains**: names learned from intercepted DNS A and AAAA answers are passed
  to the proxy, so the VPN client can apply its domain routing rules. Unknown
  addresses are passed as IPs.
* **DNS** to port 53 (UDP and TCP, over IPv4 or IPv6) is answered by the relay
  itself; queries go to the resolver (`-dns`, default `1.1.1.1:53`) as
  DNS-over-TCP through the proxy, answers are cached, and AAAA answers pass
  through — the target learns IPv6 addresses and uses them, through the tunnel.
* **IPv6 policy** (`-ipv6`):
  * `tunnel` (default) — IPv6 is relayed through the proxy like IPv4;
  * `block` — AAAA queries are answered with NODATA and captured IPv6 is
    dropped (the target stays on IPv4 inside the tunnel; useful when the VPN
    server has no IPv6 egress);
  * `bypass` — IPv6 is forwarded to the real router, which bypasses the VPN.
* **LAN destinations** (this machine's subnet and the gateway itself) are
  dialled directly, not through the VPN. IPv6 peers on the same link talk to
  each other directly and never pass through the relay.
* Connections that were already open when `lanbridge` started are reset and
  re-established through the tunnel; DHCP broadcasts are never intercepted.
* Encrypted DNS (DoH/DoT, port 443/853) is not filtered; it simply travels
  through the tunnel like any other traffic.

### VPN without v2rayN: the embedded sing-box client (`-vless`)

`lanbridge run -vless 'vless://...'` needs no external VPN client: the share
link is parsed (`internal/vless`) and an embedded instance of the
[sing-box](https://sing-box.sagernet.org/) library is started in-process with a
SOCKS5 inbound on a free loopback port; the relay dials that instead of
`-socks`.

* Supported links: VLESS (`encryption=none`) over **REALITY** (uTLS
  fingerprint from `fp`, `chrome` when absent; `pbk`, `sid`) or **TLS**
  (`sni`/`peer`, `fp`, `allowInsecure`), the `xtls-rprx-vision` flow, and the
  `tcp`, `ws`, `grpc`, `h2`/`http` and `httpupgrade` transports with their
  `host`, `path`, `serviceName` parameters. Other transports (kcp, quic,
  xhttp) and flows are rejected with a clear message.
* Only what is needed is compiled in: the SOCKS5 inbound, the VLESS outbound
  and the local DNS transport; the rest of sing-box stays out of the binary.
* The link is never printed — it carries the UUID and the REALITY key. The plan
  shows `embedded sing-box (VLESS · host:port · REALITY · xtls-rprx-vision)`
  and the local loopback address.
* `-vless` replaces `-socks`. The start-up exit-IP check goes through the
  embedded client, and `-dry-run` fails if the tunnel does not answer, so
  `lanbridge run -target 192.168.1.42 -dry-run -vless 'vless://...'` is a quick
  way to test a link before touching any device.
* The REALITY/uTLS client is enabled by the `with_utls` build tag; the Makefile
  and the launcher scripts pass it (`go build -tags with_utls ./cmd/lanbridge`).
  A build without the tag cannot use REALITY links.

## Requirements

| OS | Raw frames | Privileges |
|---|---|---|
| Windows | [Npcap](https://npcap.com/#download) — see "Npcap on Windows" below | Administrator, unless your Npcap setup admits other users (`lanbridge info` tells) |
| macOS | built-in BPF (tested on a MacBook M1) | `sudo` |
| Linux | built-in AF_PACKET | `sudo` |

### Npcap on Windows (raw frames)

Npcap is **not bundled** with lanbridge and is not part of its source or
releases: it is proprietary software whose license does not allow
redistribution inside third-party applications, so installing it is a separate
step the user does themselves. lanbridge only loads an already installed
`wpcap.dll` and checks for it at start-up (`lanbridge info`; exit code 3 when
it is missing).

1. Download the installer from the vendor's site: <https://npcap.com/#download>.
2. Run it as Administrator and keep **"WinPcap API-Compatible Mode"** checked
   (it is on by default). Without it the WinPcap-compatible API (`wpcap.dll`)
   that lanbridge uses is not installed.
3. Install to the default location, `C:\Program Files\Npcap\`. The installer
   also copies `wpcap.dll` and `Packet.dll` to `C:\Windows\System32\Npcap\` —
   that is where lanbridge loads `wpcap.dll` from
   (`%SystemRoot%\System32\Npcap\wpcap.dll`).
4. If the installer offered *"Restrict Npcap driver's access to Administrators
   only"* and you kept it checked, start lanbridge from a terminal opened **as
   Administrator**; otherwise a normal user can open the adapter.
5. Verify: `lanbridge info` shows the Npcap version and `lanbridge selftest`
   opens the adapter and sends a frame.

macOS (BPF) and Linux (AF_PACKET) need no extra driver — just `sudo`.

Go 1.27.4+ to build. No cgo: `GOOS=darwin go build` works from any OS. Build
with `-tags with_utls` (Makefile and launchers do): it enables the
REALITY/uTLS client of the embedded sing-box; without it only plain VLESS/TLS
links work with `-vless`.

gVisor's netstack is pinned to the pseudo-version Tailscale ships
(`v0.0.0-20261129202619-2c60c87d5cf0`). Newer pseudo-versions from December
2026 add a test file in `pkg/tcpip/stack` with a foreign package name, which
makes `go build` fail for every importer.

## Build and test

```
make build        # bin/lanbridge (-tags with_utls)
make test         # unit tests (golden frames come from lite-kit-MITM's hardware-verified builders)
make vet          # go vet -unsafeptr=false (the Npcap binding needs that, see internal/l2)
make cross        # windows/linux amd64 + darwin arm64/amd64
```

Without make: `go build -tags with_utls -o bin/lanbridge ./cmd/lanbridge`.

## Use

```
lanbridge info                                   # prerequisites, LAN, gateway, IPv6 router
lanbridge selftest                               # open the adapter, send a frame, ask the gateway
lanbridge devices                                # list LAN hosts (neighbour cache + ARP sweep)
lanbridge run -target 192.168.1.42 -dry-run      # resolve targets, check the proxy, show the plan
lanbridge run -target 192.168.1.42               # through the VPN (SOCKS5 127.0.0.1:10808)
lanbridge run -target 192.168.1.42 -dry-run -vless 'vless://...'   # test a VLESS link
lanbridge run -target 192.168.1.42 -vless 'vless://...'            # embedded sing-box, no v2rayN
lanbridge run -target 192.168.1.42 -for 60s -stats 5s
lanbridge run -target 192.168.1.42 -mode forward # only L2 forwarding, no VPN
```

Targets are given by IPv4 or by MAC. `-iface` and `-gateway` override detection
(useful when several adapters exist).

| Run flag | Meaning |
|---|---|
| `-mode vpn\|forward` | `vpn` (default): through the SOCKS5 proxy; `forward`: frames on L2 to the real gateway |
| `-socks ADDR` | SOCKS5 proxy of the VPN client, default `127.0.0.1:10808` |
| `-vless URL` | VLESS share link: run the embedded sing-box client for it instead of `-socks` |
| `-dns IP:PORT` | resolver queried through the proxy for intercepted DNS, default `1.1.1.1:53` |
| `-ipv6 tunnel\|block\|bypass` | `tunnel` (default): relay IPv6 through the proxy; `block`: AAAA → NODATA, IPv6 dropped; `bypass`: IPv6 to the real router |
| `-no-ipv6` | do not claim the IPv6 router's role (NDP) at all |
| `-interval`, `-stats`, `-for`, `-dry-run` | poison period, statistics period, self-stop time, print the plan and exit |

The start-up check prints the proxy's exit IP (`exit:` in the plan), which is
what the targets' traffic will look like from outside.

### Quick start: the launcher scripts

`start.sh` (macOS, Linux and Git Bash on Windows) and `start.ps1` /
`start.cmd` (Windows) walk through the whole start-up in four steps:

1. check the dependencies: the binary (built on the spot when `go` is
   installed), Npcap and administrator rights via `lanbridge info`;
2. scan the LAN with an ARP sweep and list the hosts (the gateway is left out:
   it can never be a target);
3. pick the targets — one number, several (`1,3`) or `all`;
4. pick the route — through the VPN via v2rayN's SOCKS5 (`127.0.0.1:10808`,
   checked to be listening), through the embedded sing-box client (paste a
   `vless://` link; no v2rayN needed) or without a VPN (plain L2 forwarding),
   then print the plan with the exit IP and ask for confirmation before starting.

Ctrl+C stops the interception and restores the targets' caches.

```
sudo bash ./start.sh       # macOS / Linux (asks for sudo; on macOS run it through bash)
bash ./start.sh            # Git Bash on Windows (sudo is not needed there)
.\start.ps1                # Windows PowerShell; or double-click start.cmd
sudo bash ./start.sh -for 60s   # extra arguments are passed to `lanbridge run`
```

## Scope and safety

Use it only on networks you own or administer: the targets' traffic is
redirected through your machine. Everything is restricted to the local subnet,
the gateway and this machine can never be targets, and caches self-heal in
under a minute even if the process is killed.

## Layout

```
internal/l2         raw Ethernet frames: Npcap (Windows), BPF (macOS), AF_PACKET (Linux)
internal/wire       Ethernet/ARP/IPv6/NDP encoders and parsers
internal/netinfo    finds the LAN behind a VPN TUN, gateway, neighbours, IPv6 router
internal/discovery  neighbour table, ARP sweep, resolve
internal/mitm       the spoof engine: poison, learn, relay hook, restore, statistics
internal/socks5     SOCKS5 client: CONNECT, UDP ASSOCIATE, domain names, optional auth
internal/relay      gVisor netstack (IPv4+IPv6) fed by the engine, DNS interception, LAN direct, IPv6 policy
internal/vless      vless:// link parser + embedded sing-box client (VLESS over REALITY/TLS), SOCKS5 inbound
cmd/lanbridge       the command-line tool
start.sh, start.ps1, start.cmd   launcher scripts (checks → scan → target → route → run)
```

## Roadmap

1. Daemon + GUI (device picker, live traffic, verification page), privileged helper.
2. Guide (RU + EN), installers, CI.
3. Test on Linux (AF_PACKET) — the code compiles, it has not been run there yet (macOS/BPF is tested on a MacBook M1).

## License / Лицензия

lanbridge is free software: you can redistribute it and/or modify it under the
terms of the **GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version** (GPL-3.0-or-later); the full text is in `LICENSE`. It is distributed
in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. Внесено
в честь путешественников, чья техника должна работать там, где они живут.

The license matches the embedded **sing-box** library
(<https://github.com/SagerNet/sing-box>, Copyright (C) 2022 nekohasekai), which
is GPL-3.0-or-later with an additional term: no derivative work may use the
name "sing-box" or imply association with it without prior consent. lanbridge
only uses the library and names it factually; it is not affiliated with or
endorsed by the sing-box project.

Third-party components keep their own licenses: sing-box (GPL-3.0-or-later, see
above), gVisor netstack (Apache-2.0), the remaining Go modules listed in
`go.mod`/`go.sum`. **Npcap** is proprietary, is not part of this repository or
its binaries and is installed separately — see "Npcap on Windows" above.

По-русски: `lanbridge` — свободное ПО, распространяется на условиях **GNU General
Public License версии 3 или любой более поздней** (GPL-3.0-or-later), полный текст —
в файле `LICENSE`. ПО поставляется «как есть», без каких-либо гарантий. Лицензия
выбрана ради совместимости со встроенной библиотекой sing-box (GPL-3.0-or-later,
Copyright (C) 2022 nekohasekai, с дополнительным условием о неиспользовании имени
«sing-box»; lanbridge не аффилирован с проектом sing-box и лишь использует его
библиотеку). Сторонние компоненты сохраняют свои лицензии: gVisor netstack —
Apache-2.0, остальные модули — см. `go.mod`/`go.sum`. **Npcap** — проприетарный,
в репозиторий и бинарники не входит и устанавливается отдельно (см. раздел
«Npcap на Windows»).

---

## По-русски

**`lanbridge` прокидывает трафик выбранных устройств вашей домашней сети через этот
компьютер** — тот, где стоит VPN, — не трогая ни роутер, ни сами устройства.
Компьютер сообщает выбранным устройствам по ARP (IPv4) и NDP (IPv6), что шлюз
находится по его MAC, после чего их трафик идёт через него и дальше в VPN.

### Как это работает

```
телефон ──«кто шлюз?»──▶ lanbridge: «шлюз по моему MAC»   (каждые 2 с и на каждый запрос)
телефон ──IPv4/IPv6-кадры на мой MAC──▶ lanbridge ──▶ TCP/IP-стек в user space (gVisor netstack, IPv4 + IPv6) ──▶ SOCKS5 127.0.0.1:10808 (v2rayN) ──▶ VPN
                                                    │                                   или встроенный sing-box (vless://-ссылка, -vless)
                                                    ├── DNS (порт 53 по IPv4 или IPv6, UDP/TCP): отвечает релей через прокси
                                                    ├── LAN-адреса (IPv4) и шлюз: напрямую, минуя VPN
                                                    └── IPv6: туннелируется как IPv4; -ipv6 block отбрасывает, -ipv6 bypass шлёт реальному роутеру
роутер и все остальные устройства: не затронуты
```

* Подменяется только представление **целей** о шлюзе; сам шлюз не трогается.
* Занятое устройство (Linux/Android) держит запись о шлюзе в состоянии *reachable*
  и игнорирует «лишние» ответы/анонсы с чужим MAC. Поэтому `lanbridge` ещё и спрашивает
  само устройство от имени шлюза/роутера: при ответе запись обновляется, а ответ,
  пришедший на MAC `lanbridge`, доказывает, что подмена держится (`holds: arp … ndp …`
  в статистике). Это работает и для IPv4 (ARP-запрос), и для IPv6 (neighbor solicitation
  с link-local адреса роутера).
* При остановке (Ctrl+C) кэши целей возвращаются честными ARP/NDP-ответами.
* TLS не расшифровывается и не меняется — программа работает с кадрами, не с содержимым.

### VPN-релей (`-mode vpn`, по умолчанию)

* Перехваченные пакеты **IPv4 и IPv6** попадают в TCP/IP-стек в user space. Каждое
  TCP-соединение становится SOCKS5 `CONNECT` к локальному SOCKS5 VPN-клиента (v2rayN,
  sing-box, `127.0.0.1:10808`), каждый UDP-поток — SOCKS5 `UDP ASSOCIATE`; IPv6-адреса
  передаются как IPv6-литералы или как доменное имя.
* **Домены**: имена из перехваченных DNS-ответов (A и AAAA) передаются прокси, чтобы
  VPN-клиент применял свои правила маршрутизации по доменам; неизвестные адреса идут как IP.
* **DNS** на порт 53 (UDP и TCP, по IPv4 или IPv6) отвечает сам релей: запросы уходят
  резолверу (`-dns`, по умолчанию `1.1.1.1:53`) как DNS-over-TCP через прокси, ответы
  кэшируются, AAAA-ответы проходят — устройство узнаёт IPv6-адреса и ходит по ним через туннель.
* **Политика IPv6** (`-ipv6`):
  * `tunnel` (по умолчанию) — IPv6 релеится через прокси так же, как IPv4;
  * `block` — на AAAA отвечаем NODATA, перехваченный IPv6 отбрасываем (устройство
    остаётся на IPv4 внутри туннеля; полезно, если у VPN-сервера нет IPv6);
  * `bypass` — IPv6 уходит настоящему роутеру, минуя VPN.
* **LAN-адреса** (подсеть этого компьютера и сам шлюз) набираются напрямую, не через VPN.
  IPv6-соседи в той же локальной сети общаются напрямую и через релей не идут.
* Соединения, открытые до запуска `lanbridge`, сбрасываются и переподключаются уже через
  туннель; DHCP-широковещательные пакеты не перехватываются.
* Шифрованный DNS (DoH/DoT, порты 443/853) не фильтруется — он просто идёт через туннель
  как обычный трафик.

### Без v2rayN: встроенный sing-box (`-vless`)

`lanbridge run -vless 'vless://...'` не требует внешнего VPN-клиента: ссылка
разбирается (`internal/vless`), и внутри процесса запускается встроенный
экземпляр библиотеки [sing-box](https://sing-box.sagernet.org/) с SOCKS5-входом
на свободном loopback-порту; релей ходит через него вместо `-socks`.

* Поддерживаются: VLESS (`encryption=none`) поверх **REALITY** (uTLS-отпечаток из
  `fp`, по умолчанию `chrome`; `pbk`, `sid`) или **TLS** (`sni`/`peer`, `fp`,
  `allowInsecure`), flow `xtls-rprx-vision`, транспорты `tcp`, `ws`, `grpc`,
  `h2`/`http` и `httpupgrade` с их `host`, `path`, `serviceName`. Остальные
  транспорты (kcp, quic, xhttp) и flow отклоняются с понятным сообщением.
* В бинарник попадает только нужное: SOCKS5-вход, VLESS-выход и локальный
  DNS-транспорт; остальной sing-box не компилируется.
* Ссылка никогда не печатается — в ней UUID и ключ REALITY. В плане
  показываются `embedded sing-box (VLESS · host:port · REALITY · xtls-rprx-vision)`
  и локальный loopback-адрес.
* `-vless` заменяет `-socks`. Проверка выходного IP при старте идёт через
  встроенный клиент, а `-dry-run` завершается ошибкой, если туннель не отвечает:
  `lanbridge run -target 192.168.1.42 -dry-run -vless 'vless://...'` — быстрый
  способ проверить ссылку, ничего не меняя в сети.
* Клиент REALITY/uTLS включается тегом сборки `with_utls`; Makefile и скрипты
  его передают (`go build -tags with_utls ./cmd/lanbridge`). Сборка без тега
  не сможет работать с REALITY-ссылками.

### Требования

На Windows нужен [Npcap](https://npcap.com/#download) — он не входит в
репозиторий и ставится отдельно, подробная инструкция ниже. macOS и Linux
запускаются через `sudo`
(BPF и AF_PACKET). Для сборки — Go 1.27.4+; cgo не нужен. Собирать с тегом
`with_utls` (Makefile и лаунчеры делают это сами): он включает клиент
REALITY/uTLS встроенного sing-box; без него `-vless` работает только с обычными
VLESS/TLS-ссылками.

Версия gVisor netstack закреплена на псевдоверсии, с которой собирается Tailscale
(`v0.0.0-20261129202619-2c60c87d5cf0`): более новые псевдоверсии декабря 2026
добавляют в `pkg/tcpip/stack` тестовый файл с чужим именем пакета, из-за чего
`go build` падает у всех, кто импортирует этот пакет.

### Npcap на Windows (сырые кадры)

Npcap **не встраивается** в lanbridge и не входит ни в исходники, ни в релизы:
это проприетарное ПО, лицензия которого не разрешает распространять его в
составе сторонних приложений, поэтому установка — отдельный шаг, который
пользователь делает сам. lanbridge только загружает уже установленную
`wpcap.dll` и проверяет её при старте (`lanbridge info`; код выхода 3, если её нет).

1. Скачайте установщик с сайта производителя: <https://npcap.com/#download>.
2. Запустите его от имени администратора и оставьте включённой галочку
   **«WinPcap API-Compatible Mode»** (по умолчанию она включена): без неё не
   ставится WinPcap-совместимый API (`wpcap.dll`), который использует lanbridge.
3. Ставьте в путь по умолчанию — `C:\Program Files\Npcap\`. Установщик также
   кладёт `wpcap.dll` и `Packet.dll` в `C:\Windows\System32\Npcap\` — именно
   оттуда lanbridge загружает `wpcap.dll` (`%SystemRoot%\System32\Npcap\wpcap.dll`).
4. Если в установщике оставлена галочка *«Restrict Npcap driver's access to
   Administrators only»*, запускайте lanbridge из терминала, открытого **от имени
   администратора**; иначе адаптер открывается и обычному пользователю.
5. Проверка: `lanbridge info` показывает версию Npcap, `lanbridge selftest`
   открывает адаптер и отправляет кадр.

macOS (BPF) и Linux (AF_PACKET) дополнительных драйверов не требуют — нужен
только `sudo`.

### Запуск

```
lanbridge info                                   # проверки, LAN, шлюз, IPv6-роутер
lanbridge selftest                               # открыть адаптер, отправить кадр, спросить шлюз
lanbridge devices                                # найти устройства в LAN (кэш соседей + ARP-опрос)
lanbridge run -target 192.168.1.42 -dry-run      # показать план и выходной IP прокси, ничего не меняя
lanbridge run -target 192.168.1.42               # через VPN (SOCKS5 127.0.0.1:10808)
lanbridge run -target 192.168.1.42 -dry-run -vless 'vless://...'  # проверить VLESS-ссылку
lanbridge run -target 192.168.1.42 -vless 'vless://...'           # встроенный sing-box, без v2rayN
lanbridge run -target 192.168.1.42 -for 60s -stats 5s
lanbridge run -target 192.168.1.42 -mode forward # только пересылка на L2 до шлюза, без VPN
```

Цели задаются IPv4-адресом или MAC. Флаги `-iface` и `-gateway` переопределяют
автоопределение. Основные флаги режима: `-mode vpn|forward`, `-socks ADDR`
(прокси VPN-клиента), `-vless URL` (VLESS-ссылка: встроенный sing-box вместо
`-socks`), `-dns IP:PORT` (резолвер через прокси), `-ipv6 tunnel|block|bypass`
(политика IPv6, по умолчанию `tunnel` — через прокси), `-no-ipv6` (не брать роль
IPv6-роутера), `-interval`, `-stats`, `-for`, `-dry-run`.

При старте печатается выходной IP прокси (`exit:` в плане) — именно так будут
выглядеть цели для внешнего мира.

### Быстрый запуск: скрипты-лаунчеры

`start.sh` (macOS, Linux и Git Bash на Windows) и `start.ps1` / `start.cmd`
(Windows) проводят через весь запуск в четыре шага:

1. проверяют зависимости: бинарник (собирается на месте, если установлен `go`),
   Npcap и права администратора через `lanbridge info`;
2. сканируют сеть ARP-опросом и показывают список устройств (шлюз исключён —
   целью он быть не может);
3. предлагают выбрать цели: один номер, несколько (`1,3`) или `all` — все;
4. предлагают выбрать маршрут: через VPN по SOCKS5 v2rayN (`127.0.0.1:10808`,
   скрипт проверяет, что он слушает), через встроенный sing-box (вставить
   `vless://`-ссылку; v2rayN не нужен) или без VPN (пересылка на L2 до шлюза),
   затем показывают план с выходным IP и спрашивают подтверждение перед запуском.

Ctrl+C останавливает перехват и восстанавливает кэши целей.

```
sudo bash ./start.sh       # macOS / Linux (запросит sudo; на macOS запускать через bash)
bash ./start.sh            # Git Bash на Windows (sudo там не нужен)
.\start.ps1                # PowerShell на Windows; или двойной клик по start.cmd
sudo bash ./start.sh -for 60s   # дополнительные аргументы передаются в `lanbridge run`
```

**Использовать только в сети, которой вы владеете или администрируете.** Всё
ограничено локальной подсетью; шлюз и этот компьютер целями быть не могут, а кэши
сами восстанавливаются меньше чем за минуту, даже если процесс убит.
