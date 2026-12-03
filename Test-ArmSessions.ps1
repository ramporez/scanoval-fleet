#Requires -Version 4.0
<#
.SYNOPSIS
    Проверяет, кто вошёл в систему на АРМ и не заблокирован ли экран.

.DESCRIPTION
    Для каждой машины:
      - проверяет доступность по порту 445;
      - запрашивает сессии через quser /server;
      - смотрит, запущен ли LogonUI.exe в сессии пользователя.

    Если LogonUI.exe работает в той же сессии, где сидит пользователь,
    значит экран заблокирован. Это важно для ScanOVAL: он запускается
    в интерактивной сессии, и без входа в систему ничего не выйдет.

.PARAMETER ArmListPath
    Список АРМ: .xlsx (колонка «ПК»), .csv или .txt со списком имён.

.PARAMETER Computer
    Имена компьютеров напрямую, без файла.

.PARAMETER OutCsv
    Куда сохранить результат. По умолчанию .\sessions.csv рядом со скриптом.

.EXAMPLE
    .\Test-ArmSessions.ps1 -ArmListPath "C:\ScanOVAL-work\АРМы филиала.xlsx"

.EXAMPLE
    .\Test-ArmSessions.ps1 -Computer CAB203-1A,CAB203-3B
#>
[CmdletBinding()]
param(
    [string]   $ArmListPath,
    [string[]] $Computer,
    [string]   $OutCsv,
    [int]      $TimeoutMs = 1500
)

$ErrorActionPreference = 'Continue'

function Get-TcpPeerAddress {
    param([string]$Computer, [int]$Port, [int]$TimeoutMs = 1500)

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

function Get-HostNames {
    param([string]$Path)

    $ext = [System.IO.Path]::GetExtension($Path).ToLower()

    if ($ext -eq '.xlsx') {
        $grid = ConvertFrom-ArmXlsx -Path $Path

        # ищем строку заголовков и колонку с именем ПК
        $headerIdx = -1
        for ($i = 0; $i -lt [Math]::Min($grid.Count, 15); $i++) {
            if (($grid[$i] -join '|') -match '№|п/п|пк|компьютер') { $headerIdx = $i; break }
        }

        $colHost = -1
        if ($headerIdx -ge 0) {
            $header = $grid[$headerIdx]
            for ($c = 0; $c -lt $header.Count; $c++) {
                if (([string]$header[$c]).ToLower() -match 'пк|компьютер|имя|host') { $colHost = $c; break }
            }
        }
        if ($colHost -lt 0) { $colHost = 1 }

        $res = @()
        for ($i = $headerIdx + 1; $i -lt $grid.Count; $i++) {
            $row = $grid[$i]
            if ($colHost -lt $row.Count) {
                $v = ([string]$row[$colHost]).Trim()
                if ($v) { $res += $v }
            }
        }
        return $res
    }

    # csv и txt: берём первую колонку, пропускаем заголовки
    $res = @()
    foreach ($line in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
        if (-not $line.Trim()) { continue }
        if ($line -match '№|п/п|ПК;|;ПК') { continue }

        $parts = $line -split '[;,\t]'
        $v = ''
        if ($parts.Count -ge 2) {
            # формат «номер;имя;...»
            if ($parts[0].Trim() -match '^\d+$') { $v = $parts[1].Trim() } else { $v = $parts[0].Trim() }
        } else {
            $v = $parts[0].Trim()
        }
        if ($v) { $res += $v }
    }
    return $res
}

function Get-Sessions {
    <#
        Возвращает список сессий: имя, сессия, id, состояние.
        Пустой список — никто не вошёл.
    #>
    param([string]$Computer)

    $raw = & quser.exe "/server:$Computer" 2>&1
    $code = $LASTEXITCODE

    if ($code -ne 0) {
        $text = ($raw | Out-String)
        if ($text -match '(?i)No User exists|нет пользователя') { return @() }
        throw (($raw | Where-Object { $_ -match '\S' } | Select-Object -First 1) -as [string])
    }

    $res = @()
    $lines = @($raw | ForEach-Object { [string]$_ })
    foreach ($line in $lines) {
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
            $id    = $parts[1]
            if ($parts.Count -ge 3) { $state = $parts[2] }
        } else {
            $sname = $parts[1]
            if ($parts.Count -ge 3) { $id = $parts[2] }
            if ($parts.Count -ge 4) { $state = $parts[3] }
        }

        $res += [pscustomobject]@{
            User    = $user
            Session = $sname
            Id      = $id
            State   = $state
        }
    }
    return $res
}

function Get-LogonUiSessions {
    param([string]$Computer)

    try {
        $p = Get-CimInstance -ClassName Win32_Process -Filter "Name='LogonUI.exe'" -ComputerName $Computer -ErrorAction Stop
        return @($p | ForEach-Object { [string]$_.SessionId })
    } catch {
        return @()
    }
}

# ---------------------------------------------------------------- основной цикл

$hosts = @()
if ($Computer) { $hosts = @($Computer) }
elseif ($ArmListPath) {
    if (-not (Test-Path -LiteralPath $ArmListPath)) { throw "Список не найден: $ArmListPath" }
    $hosts = @(Get-HostNames -Path $ArmListPath)
} else {
    throw 'Укажи -ArmListPath или -Computer'
}

$hosts = @($hosts | Where-Object { $_ } | Select-Object -Unique)
if ($hosts.Count -eq 0) { throw 'Список машин пуст' }

Write-Host ("Проверяю машин: {0}" -f $hosts.Count) -ForegroundColor Cyan
Write-Host ''

$rows = @()

foreach ($h in $hosts) {
    $ip = Get-TcpPeerAddress -Computer $h -Port 445 -TimeoutMs $TimeoutMs

    if (-not $ip) {
        $rows += [pscustomobject]@{
            Host = $h; IP = ''; Состояние = 'выключен'
            Пользователь = ''; Сессия = ''; Заметка = 'порт 445 не отвечает'
        }
        Write-Host ("{0,-16} выключен" -f $h) -ForegroundColor DarkGray
        continue
    }

    $sessions = @()
    $err = ''
    try { $sessions = @(Get-Sessions -Computer $h) }
    catch { $err = $_.Exception.Message }

    if ($err) {
        $rows += [pscustomobject]@{
            Host = $h; IP = $ip; Состояние = 'нет доступа'
            Пользователь = ''; Сессия = ''; Заметка = $err
        }
        Write-Host ("{0,-16} нет доступа к сессиям: {1}" -f $h, $err) -ForegroundColor Yellow
        continue
    }

    $active = @($sessions | Where-Object { $_.State -match '(?i)active|актив' })

    if ($active.Count -eq 0) {
        $state = 'нет входа'
        $note = 'сессий пользователя нет'
        if ($sessions.Count -gt 0) {
            $note = 'есть только: ' + (($sessions | ForEach-Object { "$($_.User)/$($_.State)" }) -join ', ')
        }
        $rows += [pscustomobject]@{
            Host = $h; IP = $ip; Состояние = $state
            Пользователь = ''; Сессия = ''; Заметка = $note
        }
        Write-Host ("{0,-16} {1,-12} {2}" -f $h, $state, $note) -ForegroundColor Red
        continue
    }

    $logonUi = @(Get-LogonUiSessions -Computer $h)
    $s = $active[0]
    $locked = ($logonUi -contains [string]$s.Id)

    $state = 'работает'
    if ($locked) { $state = 'заблокирован' }

    $rows += [pscustomobject]@{
        Host = $h; IP = $ip; Состояние = $state
        Пользователь = $s.User; Сессия = $s.Id
        Заметка = if ($locked) { 'экран заблокирован (LogonUI)' } else { '' }
    }

    $color = 'Green'
    if ($locked) { $color = 'Yellow' }
    Write-Host ("{0,-16} {1,-12} {2} (сессия {3})" -f $h, $state, $s.User, $s.Id) -ForegroundColor $color
}

Write-Host ''
$grouped = $rows | Group-Object Состояние | Sort-Object Name
foreach ($g in $grouped) {
    Write-Host ("  {0,-14} {1}" -f $g.Name, $g.Count)
}

if (-not $OutCsv) { $OutCsv = Join-Path (Split-Path -Parent $PSCommandPath) 'sessions.csv' }
$rows | Export-Csv -LiteralPath $OutCsv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
Write-Host ''
Write-Host ("Подробности: {0}" -f $OutCsv) -ForegroundColor Cyan

$bad = @($rows | Where-Object { $_.Состояние -in @('выключен', 'нет входа') }).Count
if ($bad -gt 0) {
    Write-Host ("Не сработает на {0} машинах — там нет входа или машина выключена." -f $bad) -ForegroundColor Yellow
}
