#Requires -Version 4.0
<#
.SYNOPSIS
    Проверяет, кто вошёл в систему на АРМ и не заблокирован ли экран.

.DESCRIPTION
    Для каждой машины:
      - определяет адрес: сначала из списка (колонка IP), иначе по имени;
      - проверяет доступность по порту 445;
      - запрашивает сессии через quser /server;
      - смотрит, запущен ли LogonUI.exe в сессии пользователя.

    Подключение идёт по IP, если он есть в списке: на этой сети имена
    иногда разрешаются в чужие адреса (устаревшие записи DNS/WINS),
    и тогда проверка попадает не на ту машину.

.PARAMETER ArmListPath
    Список АРМ: .xlsx (колонки «ПК» и «IP»), .csv или .txt.

.PARAMETER Computer
    Имена или адреса напрямую, без файла.

.PARAMETER OutCsv
    Куда сохранить результат. По умолчанию .\sessions.csv рядом со скриптом.

.EXAMPLE
    .\Test-ArmSessions.ps1 -ArmListPath "C:\ScanOVAL-work\АРМы филиала.xlsx"
#>
[CmdletBinding()]
param(
    [string]   $ArmListPath,
    [string[]] $Computer,
    [string]   $OutCsv,
    [int]      $TimeoutMs = 2000
)

$ErrorActionPreference = 'Continue'

function Get-TcpPeerAddress {
    param([string]$Computer, [int]$Port, [int]$TimeoutMs = 2000)

    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $iar = $client.BeginConnect($Computer, $Port, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne($TimeoutMs, $false) -and $client.Connected) {
            $client.EndConnect($iar)
            return $client.Client.RemoteEndPoint.Address.ToString()
        }
        return $null
    } catch {
        return $null
    } finally {
        $client.Close()
    }
}

function ConvertFrom-ArmXlsx {
    param([string]$Path)

    Add-Type -AssemblyName System.IO.Compression.FileSystem | Out-Null

    $tempCopy = Join-Path $env:TEMP ('armlist_' + [guid]::NewGuid().ToString('N') + '.xlsx')
    Copy-Item -LiteralPath $Path -Destination $tempCopy -Force
    Unblock-File -LiteralPath $tempCopy -ErrorAction SilentlyContinue

    $zip = $null
    try { $zip = [System.IO.Compression.ZipFile]::OpenRead($tempCopy) }
    catch { throw "Не удалось открыть $Path : $($_.Exception.Message)" }

    try {
        $shared = New-Object System.Collections.ArrayList
        $siEntry = $zip.Entries | Where-Object { $_.FullName -eq 'xl/sharedStrings.xml' }
        if ($siEntry) {
            $sr = New-Object System.IO.StreamReader($siEntry.Open())
            $siText = $sr.ReadToEnd()
            $sr.Close()

            $doc = New-Object System.Xml.XmlDocument
            $doc.LoadXml($siText)
            foreach ($node in $doc.SelectNodes("//*[local-name()='si']")) {
                $parts = @()
                foreach ($t in $node.SelectNodes(".//*[local-name()='t']")) { $parts += $t.InnerText }
                [void]$shared.Add(($parts -join ''))
            }
        }

        $sheetEntry = $zip.Entries | Where-Object { $_.FullName -match '^xl/worksheets/sheet1\.xml$' }
        if (-not $sheetEntry) { return @() }

        $sr2 = New-Object System.IO.StreamReader($sheetEntry.Open())
        $sheetText = $sr2.ReadToEnd()
        $sr2.Close()

        $doc2 = New-Object System.Xml.XmlDocument
        $doc2.LoadXml($sheetText)

        $grid = New-Object System.Collections.ArrayList
        foreach ($rowNode in $doc2.SelectNodes("//*[local-name()='row']")) {
            $cells = @{}
            foreach ($c in $rowNode.SelectNodes("./*[local-name()='c']")) {
                $ref = $c.GetAttribute('r')
                $letters = ($ref -replace '\d', '')
                $idx = 0
                foreach ($ch in $letters.ToCharArray()) { $idx = $idx * 26 + ([int][char]$ch - 64) }
                $idx = $idx - 1

                $type = $c.GetAttribute('t')
                $val = ''
                if ($type -eq 's') {
                    $v = $c.SelectSingleNode("./*[local-name()='v']")
                    if ($v) {
                        $n = [int]$v.InnerText
                        if ($n -lt $shared.Count) { $val = $shared[$n] }
                    }
                } elseif ($type -eq 'inlineStr') {
                    $is = $c.SelectSingleNode("./*[local-name()='is']")
                    if ($is) { $val = $is.InnerText }
                } else {
                    $v = $c.SelectSingleNode("./*[local-name()='v']")
                    if ($v) { $val = $v.InnerText }
                }
                $cells[$idx] = $val
            }

            if ($cells.Count -gt 0) {
                $max = ($cells.Keys | Measure-Object -Maximum).Maximum
                $arr = @()
                for ($i = 0; $i -le $max; $i++) {
                    if ($cells.ContainsKey($i)) { $arr += [string]$cells[$i] } else { $arr += '' }
                }
                [void]$grid.Add($arr)
            }
        }
        return $grid
    } finally {
        if ($zip) { $zip.Dispose() }
        if (Test-Path -LiteralPath $tempCopy) { Remove-Item -LiteralPath $tempCopy -Force -ErrorAction SilentlyContinue }
    }
}

function Get-Hosts {
    <#
        Возвращает список объектов: имя и IP (если он есть в списке).
        IP важнее: на этой сети имена иногда разрешаются в чужие адреса.
    #>
    param([string]$Path)

    $ext = [System.IO.Path]::GetExtension($Path).ToLower()

    if ($ext -eq '.xlsx') {
        $grid = ConvertFrom-ArmXlsx -Path $Path

        $headerIdx = -1
        for ($i = 0; $i -lt [Math]::Min($grid.Count, 15); $i++) {
            if (($grid[$i] -join '|') -match '№|п/п|пк|компьютер') { $headerIdx = $i; break }
        }

        $colHost = -1
        $colIp   = -1
        if ($headerIdx -ge 0) {
            $header = $grid[$headerIdx]
            for ($c = 0; $c -lt $header.Count; $c++) {
                $h = ([string]$header[$c]).ToLower()
                if ($colHost -lt 0 -and $h -match 'пк|компьютер|имя|host') { $colHost = $c }
                if ($colIp   -lt 0 -and $h -match '^ip|ip |адрес')          { $colIp   = $c }
            }
        }
        if ($colHost -lt 0) { $colHost = 1 }

        $res = @()
        for ($i = $headerIdx + 1; $i -lt $grid.Count; $i++) {
            $row = $grid[$i]
            $name = ''
            $ip = ''
            if ($colHost -lt $row.Count) { $name = ([string]$row[$colHost]).Trim() }
            if ($colIp -ge 0 -and $colIp -lt $row.Count) { $ip = ([string]$row[$colIp]).Trim() }
            if (-not $name) { continue }
            $res += [pscustomobject]@{ Host = $name; IP = $ip }
        }
        return $res
    }

    # csv и txt
    $res = @()
    foreach ($line in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        if (-not $line.Trim()) { continue }
        if ($line -match '№|п/п') { continue }

        $parts = @($line -split '[;,\t]' | ForEach-Object { $_.Trim() })
        $name = ''
        $ip = ''

        foreach ($p in $parts) {
            if ($p -match '^\d{1,3}(\.\d{1,3}){3}$') { $ip = $p }
            elseif ($p -and $p -notmatch '^\d+$' -and -not $name) { $name = $p }
        }

        if ($name -or $ip) {
            if (-not $name) { $name = $ip }
            $res += [pscustomobject]@{ Host = $name; IP = $ip }
        }
    }
    return $res
}

function Get-Sessions {
    param([string]$Target)

    $raw = & quser.exe "/server:$Target" 2>&1
    $code = $LASTEXITCODE

    if ($code -ne 0) {
        $text = ($raw | Out-String)
        if ($text -match '(?i)No User exists|нет пользователя') { return @() }
        throw (($raw | Where-Object { $_ -match '\S' } | Select-Object -First 1) -as [string])
    }

    $res = @()
    foreach ($line in @($raw | ForEach-Object { [string]$_ })) {
        if ($line -match '^\s*USERNAME|^\s*ИМЯ ПОЛЬЗОВАТЕЛЯ') { continue }
        if (-not $line.Trim()) { continue }

        $clean = $line.TrimStart(' ', '>')
        $parts = @($clean -split '\s{2,}' | Where-Object { $_ -ne '' })
        if ($parts.Count -lt 3) { continue }

        $user  = $parts[0]
        $state = ''
        $id    = ''
        $sname = ''

        if ($parts[1] -match '^\d+$') {
            $id = $parts[1]
            if ($parts.Count -ge 3) { $state = $parts[2] }
        } else {
            $sname = $parts[1]
            if ($parts.Count -ge 3) { $id = $parts[2] }
            if ($parts.Count -ge 4) { $state = $parts[3] }
        }

        $res += [pscustomobject]@{ User = $user; Session = $sname; Id = $id; State = $state }
    }
    return $res
}

function Get-LogonUiSessions {
    param([string]$Target)

    try {
        $p = Get-CimInstance -ClassName Win32_Process -Filter "Name='LogonUI.exe'" -ComputerName $Target -ErrorAction Stop
        return @($p | ForEach-Object { [string]$_.SessionId })
    } catch {
        return @()
    }
}

# ---------------------------------------------------------------- основной цикл

$hosts = @()
if ($Computer) {
    $hosts = @($Computer | ForEach-Object { [pscustomobject]@{ Host = $_; IP = '' } })
} elseif ($ArmListPath) {
    if (-not (Test-Path -LiteralPath $ArmListPath)) { throw "Список не найден: $ArmListPath" }
    $hosts = @(Get-Hosts -Path $ArmListPath)
} else {
    throw 'Укажи -ArmListPath или -Computer'
}

$hosts = @($hosts | Where-Object { $_.Host } )
if ($hosts.Count -eq 0) { throw 'Список машин пуст' }

Write-Host ("Проверяю машин: {0}" -f $hosts.Count) -ForegroundColor Cyan
Write-Host ''

$rows = @()

foreach ($h in $hosts) {
    # адрес: сначала из списка, иначе по имени
    $target = $h.IP
    if (-not $target) { $target = $h.Host }

    $ip = Get-TcpPeerAddress -Computer $target -Port 445 -TimeoutMs $TimeoutMs

    if (-not $ip -and $h.IP -and $h.Host -ne $h.IP) {
        # по IP не вышло — пробуем по имени
        $ip = Get-TcpPeerAddress -Computer $h.Host -Port 445 -TimeoutMs $TimeoutMs
        if ($ip) { $target = $h.Host }
    }

    if (-not $ip) {
        $rows += [pscustomobject]@{
            Host = $h.Host; IP = $h.IP; Адрес = $target; Состояние = 'не отвечает'
            Пользователь = ''; Сессия = ''; Заметка = 'порт 445 закрыт или машина выключена'
        }
        Write-Host ("{0,-16} не отвечает (порт 445)" -f $h.Host) -ForegroundColor DarkGray
        continue
    }

    # если имя разрешилось в другой адрес — это важно, предупредим
    $note = ''
    if ($h.IP -and $h.IP -ne $ip) {
        $note = "в списке $($h.IP), подключились к $ip"
        Write-Host ("{0,-16} ВНИМАНИЕ: имя указывает на {1}, а в списке {2}" -f $h.Host, $ip, $h.IP) -ForegroundColor Magenta
    }

    $sessions = @()
    $err = ''
    try { $sessions = @(Get-Sessions -Target $target) }
    catch { $err = $_.Exception.Message }

    if ($err) {
        $rows += [pscustomobject]@{
            Host = $h.Host; IP = $ip; Адрес = $target; Состояние = 'нет доступа'
            Пользователь = ''; Сессия = ''; Заметка = $err
        }
        Write-Host ("{0,-16} нет доступа к сессиям: {1}" -f $h.Host, $err) -ForegroundColor Yellow
        continue
    }

    $active = @($sessions | Where-Object { $_.State -match '(?i)active|актив' })

    if ($active.Count -eq 0) {
        $n2 = 'сессий пользователя нет'
        if ($sessions.Count -gt 0) {
            $n2 = 'есть только: ' + (($sessions | ForEach-Object { "$($_.User)/$($_.State)" }) -join ', ')
        }
        if ($note) { $n2 = $note + '; ' + $n2 }

        $rows += [pscustomobject]@{
            Host = $h.Host; IP = $ip; Адрес = $target; Состояние = 'нет входа'
            Пользователь = ''; Сессия = ''; Заметка = $n2
        }
        Write-Host ("{0,-16} {1,-12} {2}" -f $h.Host, 'нет входа', $n2) -ForegroundColor Red
        continue
    }

    $logonUi = @(Get-LogonUiSessions -Target $target)
    $s = $active[0]
    $locked = ($logonUi -contains [string]$s.Id)

    $state = 'работает'
    if ($locked) { $state = 'заблокирован' }
    if ($note) { if ($note) { $note = $note + '; ' } }
    if ($locked) { $note = $note + 'экран заблокирован (LogonUI)' }

    $rows += [pscustomobject]@{
        Host = $h.Host; IP = $ip; Адрес = $target; Состояние = $state
        Пользователь = $s.User; Сессия = $s.Id; Заметка = $note
    }

    $color = 'Green'
    if ($locked) { $color = 'Yellow' }
    Write-Host ("{0,-16} {1,-12} {2} (сессия {3})" -f $h.Host, $state, $s.User, $s.Id) -ForegroundColor $color
}

Write-Host ''
foreach ($g in ($rows | Group-Object Состояние | Sort-Object Name)) {
    Write-Host ("  {0,-14} {1}" -f $g.Name, $g.Count)
}

if (-not $OutCsv) { $OutCsv = Join-Path (Split-Path -Parent $PSCommandPath) 'sessions.csv' }
$rows | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
Write-Host ''
Write-Host ("Подробности: {0}" -f $OutCsv) -ForegroundColor Cyan

$bad = @($rows | Where-Object { $_.Состояние -in @('не отвечает', 'нет входа') }).Count
if ($bad -gt 0) {
    Write-Host ("ScanOVAL не сработает на {0} машинах — нет входа или машина недоступна." -f $bad) -ForegroundColor Yellow
}
