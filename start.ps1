# lanbridge launcher: checks dependencies, scans the LAN, lets you pick the
# targets and the route (VPN via SOCKS5, or plain forwarding), shows the plan
# and starts the interception.
# Any arguments are passed on to `lanbridge run`, e.g. `.\start.ps1 -for 60s`.
#
# Run from PowerShell:  .\start.ps1
# or double-click start.cmd (it bypasses the execution policy).

$utf8 = New-Object System.Text.UTF8Encoding($false)
[Console]::OutputEncoding = $utf8
$OutputEncoding = $utf8
try { chcp 65001 > $null } catch {}

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root
$Socks = '127.0.0.1:10808'

function Say([string]$Text) { Write-Host $Text }
function Hr { Write-Host ('-' * 60) }

# Invoke-Lanbridge runs the binary, captures stdout and stderr as UTF-8 text and
# returns the exit code with them (Start-Process does not garble Russian text
# the way PowerShell's native-command redirection can).
function Invoke-Lanbridge {
	param([string[]]$Arguments)
	$out = [IO.Path]::GetTempFileName()
	$err = [IO.Path]::GetTempFileName()
	try {
		$quoted = @($Arguments | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } })
		$p = Start-Process -FilePath $Bin -ArgumentList $quoted -NoNewWindow -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
		$stdout = [string](Get-Content -Raw -Encoding UTF8 -ErrorAction SilentlyContinue $out)
		$stderr = [string](Get-Content -Raw -Encoding UTF8 -ErrorAction SilentlyContinue $err)
		return [pscustomobject]@{ Code = $p.ExitCode; Out = $stdout; Err = $stderr }
	}
	finally {
		Remove-Item -Force -ErrorAction SilentlyContinue $out, $err
	}
}

Say 'lanbridge — запуск'
Hr
Say '[1/4] Проверка зависимостей...'

$Bin = Join-Path $Root 'bin\lanbridge.exe'
if (-not (Test-Path $Bin)) {
	$go = Get-Command go -ErrorAction SilentlyContinue
	if ($go) {
		Say '      бинарник не найден — собираю (go build)...'
		Push-Location $Root
		& go build -tags with_utls -o 'bin\lanbridge.exe' './cmd/lanbridge'
		$buildCode = $LASTEXITCODE
		Pop-Location
		if ($buildCode -ne 0 -or -not (Test-Path $Bin)) {
			Say '      не удалось собрать; выполните вручную: make build'
			exit 1
		}
	}
	else {
		Say "      бинарник не найден ($Bin). Соберите его: make build (нужен Go 1.27.4+)"
		exit 1
	}
}
Say "      бинарник: $Bin"

# `lanbridge info` checks Npcap, admin rights, finds the LAN and the gateway;
# on failure it prints what is wrong and exits with 3 (Npcap) or 4 (admin).
$info = Invoke-Lanbridge @('info')
if ($info.Code -ne 0) {
	Say ($info.Out + $info.Err).TrimEnd()
	Say '      проверка не пройдена — исправьте то, что указано выше, и запустите снова'
	exit 1
}
Say $info.Out.TrimEnd()
$infoText = $info.Out
$GwIP = ''
$GwMAC = ''
if ($infoText -match 'gateway (\d+\.\d+\.\d+\.\d+)') { $GwIP = $Matches[1] }
if ($infoText -match 'gateway \d+\.\d+\.\d+\.\d+ at ([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})') { $GwMAC = $Matches[1].ToLower() }

Say ''
Say '[2/4] Сканирую локальную сеть (ARP-опрос, ~2 с)...'
$scan = Invoke-Lanbridge @('devices')
if ($scan.Code -ne 0) {
	Say ($scan.Out + $scan.Err).TrimEnd()
	Say '      не удалось просканировать сеть'
	exit 1
}
$ips = @()
$macs = @()
foreach ($line in ($scan.Out -split "`r?`n")) {
	if ($line -match '^\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\b') {
		$ip = $Matches[1]
		$mac = $Matches[2].ToLower()
		# The gateway can never be a target.
		if ($ip -eq $GwIP) { continue }
		if ($GwMAC -and $mac -eq $GwMAC) { continue }
		$ips += $ip
		$macs += $mac
	}
}
$n = $ips.Count
if ($n -eq 0) {
	Say '      в сети не найдено ни одного устройства (кроме шлюза и этого компьютера)'
	exit 1
}
Say "      найдено устройств: $n"
Say ''
Say '   №  IPv4-адрес        MAC'
for ($i = 0; $i -lt $n; $i++) {
	Write-Host ('{0,4}  {1,-15}  {2}' -f ($i + 1), $ips[$i], $macs[$i])
}

Say ''
Say '[3/4] Выберите цель (цели):'
Say "      номер (например 2), несколько через запятую (1,3) или 'all' — все устройства"
$targets = @()
while ($targets.Count -eq 0) {
	$choice = (Read-Host '>').Trim()
	if ($choice -eq '') { continue }
	if ($choice -match '^(all|a|все|весь)$') {
		$targets = @($ips)
		break
	}
	$ok = $true
	$picked = @()
	foreach ($tok in ($choice -split '[,\s]+' | Where-Object { $_ -ne '' })) {
		if ($tok -notmatch '^\d+$') {
			Say "      '$tok' — не номер; введите номер, список номеров или 'all'"
			$ok = $false
			break
		}
		$idx = [int]$tok
		if ($idx -lt 1 -or $idx -gt $n) {
			Say "      нет устройства №$idx (есть 1..$n)"
			$ok = $false
			break
		}
		$ip = $ips[$idx - 1]
		if ($picked -notcontains $ip) { $picked += $ip }
	}
	if ($ok -and $picked.Count -gt 0) { $targets = $picked }
}
Say ('      выбрано: ' + ($targets -join ', '))

Say ''
Say '[4/4] Как проксировать трафик?'
Say "  1) через VPN — локальный SOCKS5 $Socks (v2rayN / sing-box и т.п.)  [по умолчанию]"
Say '  2) через VPN — встроенный sing-box по VLESS-ссылке (vless://...), v2rayN не нужен'
Say '  3) без VPN — только пересылка на реальный шлюз (проверка связности)'
$mode = 'vpn'
$vlessUrl = ''
while ($true) {
	$m = (Read-Host 'Выбор [1]').Trim()
	if ($m -eq '' -or $m -eq '1' -or $m -match '^(vpn|впн)$') { $mode = 'vpn'; break }
	if ($m -eq '2' -or $m -match '^(vless|влэсс)$') { $mode = 'vpn'; $vless = $true; break }
	if ($m -eq '3' -or $m -match '^(forward|без)$') { $mode = 'forward'; break }
	Say '      введите 1, 2 или 3'
}
if ($mode -eq 'vpn' -and $vless) {
	while ($true) {
		$vlessUrl = (Read-Host 'VLESS-ссылка (vless://...)').Trim()
		if ($vlessUrl -eq '') { Say '      ссылка пустая'; continue }
		if ($vlessUrl -notmatch '^vless://') { Say '      ссылка должна начинаться с vless://'; continue }
		break
	}
}
elseif ($mode -eq 'vpn') {
	$hostPart, $portPart = $Socks.Split(':')
	$reachable = $false
	$client = New-Object Net.Sockets.TcpClient
	try {
		$task = $client.ConnectAsync($hostPart, [int]$portPart)
		$reachable = $task.Wait(2000) -and $client.Connected
	}
	catch { $reachable = $false }
	finally { $client.Close() }
	if (-not $reachable) {
		Say "      SOCKS5-прокси $Socks не отвечает."
		Say '      Запустите VPN-клиент (v2rayN с включённым локальным SOCKS-входом) или выберите пункт 2 (встроенный sing-box) и попробуйте снова.'
		exit 1
	}
	Say "      прокси $Socks отвечает"
}

$targetArgs = @()
foreach ($t in $targets) { $targetArgs += @('-target', $t) }
$modeArgs = @('-mode', $mode)
if ($mode -eq 'vpn') {
	if ($vless) { $modeArgs += @('-vless', $vlessUrl) } else { $modeArgs += @('-socks', $Socks) }
}
$extra = @($args)

Say ''
Say 'План запуска:'
Hr
$dry = Invoke-Lanbridge (@('run') + $targetArgs + $modeArgs + @('-dry-run') + $extra)
Say ($dry.Out + $dry.Err).TrimEnd()
if ($dry.Code -ne 0) {
	Say 'не удалось подготовить запуск'
	exit 1
}
Hr
$yn = (Read-Host 'Запустить перехват? [Y/n]').Trim()
if (-not ($yn -eq '' -or $yn -match '^(y|yes|д|да)$')) {
	Say 'Отменено.'
	exit 0
}

Say 'Запускаю... Остановить — Ctrl+C (кэши целей будут восстановлены).'
Hr
$runArgs = $targetArgs + $modeArgs + $extra
& $Bin @runArgs
$code = $LASTEXITCODE
Say ''
if ($code -eq 0) {
	Say 'Готово: перехват остановлен, кэши целей восстановлены.'
}
else {
	Say "lanbridge завершился с кодом $code"
}
exit $code
