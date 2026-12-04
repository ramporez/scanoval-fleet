#Requires -Version 4.0
<#
.SYNOPSIS
    Массовый анализ защищённости АРМ средством ScanOVAL (ФСТЭК России).

.DESCRIPTION
    Автоматизирует полный цикл работ по приказу Минздрава:
      1. подготовка общей папки (MSI + список уязвимостей + агент);
      2. раскатка на список АРМ;
      3. установка ScanOVAL;
      4. запуск сканирования в интерактивной сессии каждого АРМ;
      5. сбор HTML-отчётов;
      6. упаковка по требованиям приказа: «<учреждение>. <ИСПДн>. АРМ №N.zip» -> «<учреждение>.zip».

    ScanOVAL не имеет командной строки (WPF-приложение, требует администратора),
    поэтому сканирование выполняется агентом OvalRunner.ps1, который запускает
    программу в сессии пользователя и управляет её окном через UI Automation.

.PARAMETER SourceDir
    Папка, где лежат scanoval.msi и AllForFSTEC_*.xml. По умолчанию — папка скрипта.

.PARAMETER ArmListPath
    Список АРМ: .xlsx, .csv или .txt. Нужны колонки «№ АРМ» и «ПК» (имя хоста).
    Если колонки с хостом нет, имя собирается по шаблону -NamePattern.

.PARAMETER StageShare
    Общая папка для дистрибутива, например \\srv\Distr\ScanOVAL.

.PARAMETER CollectDir
    Локальная папка, куда собираются HTML-отчёты.

.PARAMETER ScanTimeoutMin
    Сколько ждать отчёт по одному АРМ, минут. По умолчанию 30.
    Ориентир: на реальной машине проверка занимает 3-5 минут, на слабой с большим
    числом уязвимостей — до 15-20. Худший случай на АРМ = ScanTimeoutMin * ScanAttempts.

.PARAMETER ScanAttempts
    Сколько раз перезапускать агента, если он не смог. По умолчанию 3.
    Закрытое пользователем окно, зависший ScanOVAL — всё лечится повтором.

.PARAMETER Transport
    PsExec - запуск через «psexec -i -s»: GUI виден, пароли не нужны. Рекомендуется.
    WinRM  - задача планировщика под вошедшим пользователем (LogonType Interactive).
    Auto   - PsExec, если найден, иначе WinRM.
    Gpo    - только сгенерировать файлы и инструкцию для GPO.

.EXAMPLE
    .\Start-OvalFleet.ps1
    Интерактивный мастер: спросит всё необходимое.

.EXAMPLE
    .\Start-OvalFleet.ps1 -SkipWizard -ArmListPath .\АРМы.csv -Transport PsExec `
        -StageShare \\srv\Distr\ScanOVAL -CollectDir .\out
#>
[CmdletBinding()]
param(
    [string]        $SourceDir,
    [string]        $ArmListPath,
    [string]        $StageShare,
    [string]        $CollectDir,
    [string]        $ReportNameTemplate = '{org}. {ispdn}. АРМ №{arm}',
    [string]        $ArchiveName        = '{org}',
    [string]        $OrgName            = '',
    [string]        $RemoteWorkDir      = 'C:\ScanOVAL',
    [ValidateSet('Auto','PsExec','WinRM','Gpo')]
    [string]        $Transport          = 'Auto',
    [ValidateSet('Msi','Portable')]
    [string]        $InstallMode        = 'Msi',
    [string]        $PsExecPath,
    [System.Management.Automation.PSCredential] $Credential,
    [int]           $ScanTimeoutMin     = 30,
    [int]           $ScanAttempts       = 3,
    [switch]        $AgentAsSystem,
    [switch]        $RepairSmb,
    [int]           $MaxParallel        = 1,
    [string]        $NamePattern        = 'ARM[-_ ]?{0}',
    [switch]        $UseAD,
    [switch]        $XmlFromShare,
    [switch]        $SkipWizard,
    [switch]        $DryRun,
    [switch]        $CollectOnly,
    [switch]        $PackageOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region ---------------------------------------------------------------- утилиты

$script:Cfg = @{
    SourceDir       = $SourceDir
    ArmListPath     = $ArmListPath
    StageShare      = $StageShare
    CollectDir      = $CollectDir
    RemoteWorkDir   = $RemoteWorkDir
    ReportTemplate  = $ReportNameTemplate
    ArchiveName     = $ArchiveName
    OrgName         = $OrgName
    Transport       = $Transport
    InstallMode     = $InstallMode
    PsExecPath      = $PsExecPath
    Credential      = $Credential
    TimeoutMin      = $ScanTimeoutMin
    ScanAttempts    = $ScanAttempts
    AgentAsSystem   = [bool]$AgentAsSystem
    RepairSmb       = [bool]$RepairSmb
    MaxParallel     = $MaxParallel
    NamePattern     = $NamePattern
    UseAD           = [bool]$UseAD
    XmlFromShare    = [bool]$XmlFromShare
    DryRun          = [bool]$DryRun
}

$script:LogFile = $null
$script:State   = @{}   # результаты по каждому АРМ

function Write-Log {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO','WARN','ERR','OK','STEP')][string]$Level = 'INFO'
    )
    $color = @{ INFO='Gray'; WARN='Yellow'; ERR='Red'; OK='Green'; STEP='Cyan' }[$Level]
    $line  = '[{0}][{1,-4}] {2}' -f (Get-Date).ToString('HH:mm:ss'), $Level, $Message
    Write-Host $line -ForegroundColor $color
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 } catch { }
    }
}

function Write-Step {
    param([string]$Title)
    Write-Host ''
    Write-Host ('=' * 74) -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ('=' * 74) -ForegroundColor DarkCyan
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value "`r`n=== $Title ===" -Encoding UTF8 } catch { }
    }
}

function Read-Answer {
    param(
        [Parameter(Mandatory)][string]$Prompt,
        [string]$Default,
        [switch]$Secret,
        [switch]$Required
    )
    while ($true) {
        $suffix = ''
        if ($Default) { $suffix = " [$Default]" }
        Write-Host ("  {0}{1}: " -f $Prompt, $suffix) -NoNewline -ForegroundColor White

        if ($Secret) {
            $ss = Read-Host -AsSecureString
            if ($ss.Length -eq 0 -and -not $Required) { return $null }
            return $ss
        }

        $answer = Read-Host
        if ([string]::IsNullOrWhiteSpace($answer)) {
            if ($Default) { return $Default }
            if (-not $Required) { return '' }
            Write-Host '    Значение обязательно.' -ForegroundColor Yellow
            continue
        }
        return $answer.Trim()
    }
}

function Confirm-Action {
    param([string]$Prompt, [bool]$DefaultYes = $true)
    $hint = 'y/n'
    if ($DefaultYes) { $hint = 'Y/n' } else { $hint = 'y/N' }
    Write-Host ("  {0} [{1}]: " -f $Prompt, $hint) -NoNewline -ForegroundColor White
    $a = Read-Host
    if ([string]::IsNullOrWhiteSpace($a)) { return $DefaultYes }
    return ($a -match '^[YyДд]')
}

function Get-TcpPeerAddress {
    <#
        Пробует соединиться с портом и возвращает фактический адрес, с которым
        установлено соединение. Это самый точный IP: он не зависит от DNS
        и от того, сколько адаптеров у машины.
        $null — порт закрыт или узел недоступен.
    #>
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

function Test-TcpPort {
    param([string]$Computer, [int]$Port, [int]$TimeoutMs = 1500)
    $addr = Get-TcpPeerAddress -Computer $Computer -Port $Port -TimeoutMs $TimeoutMs
    return [bool]$addr
}

function Get-SafeFileName {
    param([string]$Name)
    $bad = [System.IO.Path]::GetInvalidFileNameChars()
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Name.ToCharArray()) {
        if ($bad -contains $ch) { [void]$sb.Append('_') } else { [void]$sb.Append($ch) }
    }
    return $sb.ToString().Trim()
}

function Expand-Name {
    <#
        Подставляет в шаблон имя учреждения, ИСПДн, номер АРМ и имя машины.
        Токены: {org}, {ispdn}, {arm}, {host}, {ip} (и {0} для совместимости).
        По инструкции имя отчёта: «ГБУЗ НО «учреждение». ИСПДн. АРМ №N».
        {host} и {ip} в шаблон по умолчанию не входят — это для внутренних
        прогонов, когда нужно видеть, с какой машины снят отчёт.
    #>
    param(
        [string]$Template,
        [pscustomobject]$Arm
    )

    $org   = ''
    if ($script:Cfg.OrgName) { $org = $script:Cfg.OrgName }

    $ispdn = ''
    if ($Arm -and $Arm.PSObject.Properties['Ispdn'] -and $Arm.Ispdn) { $ispdn = [string]$Arm.Ispdn }

    $num = ''
    if ($Arm) { $num = [string]$Arm.Arm }

    $hostName = ''
    if ($Arm -and $Arm.PSObject.Properties['Host'] -and $Arm.Host) { $hostName = [string]$Arm.Host }

    $addr = ''
    if ($Arm -and $Arm.PSObject.Properties['IP'] -and $Arm.IP) { $addr = [string]$Arm.IP }

    $out = $Template
    $out = $out.Replace('{org}',   $org)
    $out = $out.Replace('{ispdn}', $ispdn)
    $out = $out.Replace('{arm}',   $num)
    $out = $out.Replace('{host}',  $hostName)
    $out = $out.Replace('{ip}',    $addr)
    $out = $out.Replace('{0}',     $num)

    # пустая часть не должна оставлять двойных точек и пробелов
    $out = $out -replace '\.\s*\.', '.'
    $out = $out -replace '\s{2,}', ' '
    return $out.Trim(' ', '.')
}

$script:ReportCache = @{}

function Get-ReportStats {
    <#
        Разбирает HTML-отчёт ScanOVAL: реквизиты (№ отчёта, № сканирования,
        профиль, время) и таблицу уровней опасности.
        Именно эти данные Инструкция требует отражать в акте.
        Результат кэшируется: отчёт весит несколько мегабайт.
    #>
    param([string]$Path)

    if ($script:ReportCache.ContainsKey($Path)) { return $script:ReportCache[$Path] }

    $res = [pscustomobject]@{
        Count       = 0
        Critical    = 0
        High        = 0
        Medium      = 0
        Low         = 0
        Unavailable = 0
        TotalRaw    = 0
        ReportId    = ''
        ScanId      = ''
        Profile     = ''
        Started     = ''
        Finished    = ''
        Generated   = ''
    }

    if (-not (Test-Path -LiteralPath $Path)) {
        $script:ReportCache[$Path] = $res
        return $res
    }

    try {
        $text = Get-Content -LiteralPath $Path -Raw -Encoding UTF8

        # --- реквизиты: таблица «ключ — значение»
        if ($text -match '(?s)<table class="reportInfo">(.*?)</table>') {
            $infoBlock = $Matches[1]
            foreach ($row in [regex]::Matches($infoBlock, '(?s)<tr[^>]*>(.*?)</tr>')) {
                $cells = [regex]::Matches($row.Groups[1].Value, '(?s)<td[^>]*>(.*?)</td>')
                if ($cells.Count -lt 2) { continue }
                $key = ($cells[0].Groups[1].Value -replace '<[^>]+>', '').Trim()
                $val = ($cells[1].Groups[1].Value -replace '<[^>]+>', '').Trim()
                switch -Regex ($key) {
                    '^№ отчета'      { $res.ReportId = $val }
                    '^№ сканирования'{ $res.ScanId = $val }
                    '^Профиль'       { $res.Profile = $val }
                    '^Начало'        {
                        $res.Started = $val
                        if ($val -match '^(.*?)\s*/\s*(.*)$') {
                            $res.Started  = $Matches[1].Trim()
                            $res.Finished = $Matches[2].Trim()
                        }
                    }
                    '^Формирование'  { $res.Generated = $val }
                }
            }
        }

        # --- уровни опасности
        if ($text -match '(?s)<table class="statTable">(.*?)</table>') {
            $statBlock = $Matches[1]
            foreach ($row in [regex]::Matches($statBlock, '(?s)<tr[^>]*>(.*?)</tr>')) {
                $cells = [regex]::Matches($row.Groups[1].Value, '(?s)<td[^>]*>(.*?)</td>')
                if ($cells.Count -lt 3) { continue }

                $label = ($cells[0].Groups[1].Value -replace '<[^>]+>', '').Trim()
                $found = 0
                $total = 0
                [void][int]::TryParse(($cells[1].Groups[1].Value -replace '<[^>]+>', '').Trim(), [ref]$found)
                [void][int]::TryParse(($cells[2].Groups[1].Value -replace '<[^>]+>', '').Trim(), [ref]$total)

                switch -Regex ($label) {
                    '^Критический' { $res.Critical    = $found }
                    '^Высокий'     { $res.High        = $found }
                    '^Средний'     { $res.Medium      = $found }
                    '^Низкий'      { $res.Low         = $found }
                    '^Недоступно'  { $res.Unavailable = $found }
                    '^Всего'       { $res.TotalRaw    = $total; if ($found -gt 0) { $res.Count = $found } }
                }
            }
        }

        # запасной вариант: заголовок «Уязвимости [N]»
        if ($res.Count -eq 0 -and $text -match '(?s)Уязвимости\s*\[(\d+)\]') {
            $res.Count = [int]$Matches[1]
        }

        $script:ReportCache[$Path] = $res
        return $res
    } catch {
        $script:ReportCache[$Path] = $res
        return $res
    }
}

function ConvertTo-RtfText {
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $code = [int]$ch
        if ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($ch -eq '{') { [void]$sb.Append('\{') }
        elseif ($ch -eq '}') { [void]$sb.Append('\}') }
        elseif ($code -lt 128) { [void]$sb.Append($ch) }
        else { [void]$sb.Append('\u' + $code + '?') }
    }
    return $sb.ToString()
}

#endregion

#region ------------------------------------------------------------ конфигурация

function Resolve-Configuration {
    Write-Step 'Настройка'

    # --- папка с дистрибутивом
    if (-not $script:Cfg.SourceDir) {
        $script:Cfg.SourceDir = $PSScriptRoot
    }
    if (-not (Test-Path -LiteralPath $script:Cfg.SourceDir)) {
        throw "Папка с дистрибутивом не найдена: $($script:Cfg.SourceDir)"
    }

    # ищем msi и xml, если лежат во вложенной папке scanoval
    $probeDirs = @($script:Cfg.SourceDir, (Join-Path $script:Cfg.SourceDir 'scanoval'))
    foreach ($d in $probeDirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        if (-not $script:MsiPath) {
            $m = Get-ChildItem -LiteralPath $d -Filter '*.msi' -File -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($m) { $script:MsiPath = $m.FullName }
        }
        if (-not $script:DefFiles -or $script:DefFiles.Count -eq 0) {
            $x = @(Get-ChildItem -LiteralPath $d -Filter 'AllForFSTEC*.xml' -File -ErrorAction SilentlyContinue)
            if ($x.Count -gt 0) { $script:DefFiles = $x.FullName }
        }
    }

    # --- упаковка без сети: дистрибутив и список уязвимостей не нужны
    if ($PackageOnly) {
        if (-not $script:Cfg.CollectDir) {
            throw 'Для -PackageOnly нужен -CollectDir: папка, где лежат готовые HTML-отчёты.'
        }
        if (-not (Test-Path -LiteralPath $script:Cfg.CollectDir)) {
            throw "Папка сбора не найдена: $($script:Cfg.CollectDir)"
        }
        $script:LogFile = Join-Path $script:Cfg.CollectDir 'fleet.log'
        Write-Log ("Папка сбора: " + $script:Cfg.CollectDir) 'OK'
        return
    }

    if (-not $script:MsiPath -and $script:Cfg.InstallMode -eq 'Msi') {
        throw "В папке $($script:Cfg.SourceDir) не найден scanoval.msi"
    }
    if (-not $script:DefFiles -or $script:DefFiles.Count -eq 0) {
        Write-Log 'Не найден список уязвимостей AllForFSTEC*.xml — укажи его вручную.' 'WARN'
        $p = Read-Answer -Prompt 'Путь к XML со списком уязвимостей' -Required
        $script:DefFiles = @($p)
    }

    Write-Log ("Дистрибутив : " + $script:MsiPath) 'OK'
    foreach ($f in $script:DefFiles) {
        Write-Log ("Уязвимости  : {0} ({1:N1} МБ)" -f (Split-Path $f -Leaf), ((Get-Item $f).Length / 1MB)) 'OK'
    }

    # --- список АРМ
    if (-not $script:Cfg.ArmListPath) {
        $cand = Get-ChildItem -Path (Join-Path $script:Cfg.SourceDir '*') -Include '*.xlsx','*.csv','*.txt' -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match 'АРМ|arm' } | Select-Object -First 1
        if ($cand) { $script:Cfg.ArmListPath = $cand.FullName }
    }
    if (-not $script:Cfg.ArmListPath -and -not $script:Cfg.UseAD) {
        $script:Cfg.ArmListPath = Read-Answer -Prompt 'Путь к списку АРМ (.xlsx/.csv/.txt)' -Required
    }

    # --- общая папка
    if (-not $script:Cfg.StageShare) {
        $script:Cfg.StageShare = Read-Answer -Prompt 'Общая папка для дистрибутива (UNC)' -Required
    }
    if ($script:Cfg.StageShare -notmatch '^\\\\') {
        Write-Log "StageShare не похож на UNC-путь: $($script:Cfg.StageShare)" 'WARN'
    }

    # --- папка сбора
    if (-not $script:Cfg.CollectDir) {
        $script:Cfg.CollectDir = Join-Path $PSScriptRoot ('out\' + (Get-Date -Format 'yyyy-MM-dd_HHmm'))
    }
    if (-not (Test-Path -LiteralPath $script:Cfg.CollectDir)) {
        New-Item -ItemType Directory -Force -Path $script:Cfg.CollectDir | Out-Null
    }
    $script:LogFile = Join-Path $script:Cfg.CollectDir 'fleet.log'
    Write-Log ("Сбор отчётов: " + $script:Cfg.CollectDir) 'OK'

    # --- транспорт
    if ($script:Cfg.Transport -eq 'Auto') {
        if (Find-PsExec) {
            $script:Cfg.Transport = 'PsExec'
        } elseif (Get-Command 'Invoke-Command' -ErrorAction SilentlyContinue) {
            $script:Cfg.Transport = 'WinRM'
        } else {
            $script:Cfg.Transport = 'PsExec'
        }
    }
    Write-Log ("Транспорт   : " + $script:Cfg.Transport) 'OK'

    # --- учётные данные
    if (-not $script:Cfg.Credential -and -not $script:Cfg.DryRun -and -not $PackageOnly -and -not $CollectOnly -and -not $SkipWizard) {
        $dom = $env:USERDOMAIN
        $usr = $env:USERNAME
        if (Confirm-Action -Prompt "Использовать текущие учётные данные ($dom\$usr) для доступа к АРМ?" -DefaultYes $true) {
            # работаем от текущего пользователя, явные креды не нужны
        } else {
            $u = Read-Answer -Prompt 'Домен\пользователь (админ на АРМ)' -Required
            $p = Read-Answer -Prompt 'Пароль' -Secret -Required
            $script:Cfg.Credential = New-Object System.Management.Automation.PSCredential($u, $p)
        }
    }
}

function Find-PsExec {
    if ($script:Cfg.PsExecPath -and (Test-Path -LiteralPath $script:Cfg.PsExecPath)) {
        return $script:Cfg.PsExecPath
    }
    $candidates = @(
        (Join-Path $PSScriptRoot 'PsExec.exe'),
        (Join-Path $PSScriptRoot 'tools\PsExec.exe'),
        (Join-Path $env:SystemRoot 'System32\PsExec.exe'),
        'C:\Sysinternals\PsExec.exe',
        'C:\Tools\PsExec.exe'
    )
    foreach ($c in $candidates) {
        if (Test-Path -LiteralPath $c) { $script:Cfg.PsExecPath = $c; return $c }
    }
    $cmd = Get-Command 'PsExec.exe' -ErrorAction SilentlyContinue
    if ($cmd) { $script:Cfg.PsExecPath = $cmd.Source; return $cmd.Source }
    return $null
}

#endregion

#region ------------------------------------------------------------- список АРМ

function ConvertFrom-ArmXlsx {
    <#
        Читает первый лист .xlsx без Excel и COM:
        xlsx — это zip, внутри xl/sharedStrings.xml и xl/worksheets/sheet1.xml.
        Возвращает массив строк, каждая строка — массив строк по колонкам.
    #>
    param([string]$Path)

    Add-Type -AssemblyName System.IO.Compression.FileSystem | Out-Null

    # читаем копию: исходник может быть занят синхронизацией или открыт в Excel
    $tempCopy = Join-Path $env:TEMP ('armlist_' + [guid]::NewGuid().ToString('N') + '.xlsx')
    Copy-Item -LiteralPath $Path -Destination $tempCopy -Force
    Unblock-File -LiteralPath $tempCopy -ErrorAction SilentlyContinue

    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($tempCopy)
    } catch {
        throw "Не удалось открыть $Path : $($_.Exception.Message)"
    }

    try {
        # общие строки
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

        # первый лист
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

function Get-RemoteComputerName {
    <#
        Настоящее имя компьютера, к которому подключились.
        Нужно для проверки личности: в отчёте ScanOVAL имени компьютера нет,
        поэтому перепутанную машину иначе не заметить — отчёт ушёл бы с чужими
        данными под именем другого АРМ.
        Сначала через CIM, затем через PsExec: пишем %COMPUTERNAME% в файл на C$.
    #>
    param([string]$Target)

    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ComputerName $Target -ErrorAction Stop
        if ($cs -and $cs.Name) { return [string]$cs.Name }
    } catch { }

    try {
        $workDir = $script:Cfg.RemoteWorkDir
        $outDir  = Join-Path $workDir 'out'
        $cmd = 'cmd.exe /c "if not exist "' + $outDir + '" mkdir "' + $outDir + '" & echo %COMPUTERNAME%> "' + (Join-Path $outDir 'hostname.txt') + '""'
        $null = Invoke-PsExec -Computer $Target -Arguments $cmd -Wait -TimeoutSec 60
        Start-Sleep -Seconds 1

        $drive = $workDir.Substring(0, 1)
        $rest  = $workDir.Substring(2)
        $unc   = "\\$Target\$drive`$\$rest\out\hostname.txt"

        if (Test-Path -LiteralPath $unc) {
            $name = (Get-Content -LiteralPath $unc -Raw -ErrorAction SilentlyContinue)
            if ($name) { return $name.Trim() }
        }
    } catch { }

    return ''
}

function Import-ArmList {
    param([string]$Path, [string]$Pattern)

    if ($Path -and -not (Test-Path -LiteralPath $Path)) {
        throw "Список АРМ не найден: $Path"
    }

    $grid = @()
    $ext = ''
    if ($Path) { $ext = [System.IO.Path]::GetExtension($Path).ToLower() }

    switch ($ext) {
        '.xlsx' { $grid = ConvertFrom-ArmXlsx -Path $Path }
        '.csv'  {
            $first = Get-Content -LiteralPath $Path -TotalCount 1 -Encoding UTF8
            $delim = ','
            if ($first -and ($first.Split(';').Count -gt $first.Split(',').Count)) { $delim = ';' }

            $rows = @(Import-Csv -LiteralPath $Path -Delimiter $delim -Encoding UTF8)
            if ($rows.Count -gt 0) {
                $grid += ,@($rows[0].PSObject.Properties.Name)
                foreach ($r in $rows) { $grid += ,@($r.PSObject.Properties.Value) }
            }
        }
        default {
            $grid = @()
            foreach ($l in (Get-Content -LiteralPath $Path -Encoding UTF8)) {
                if ($l.Trim()) { $grid += ,@($l.Trim()) }
            }
        }
    }

    # --- ищем строку заголовков: та, где есть «№» или «п/п»
    $headerIdx = -1
    for ($i = 0; $i -lt [Math]::Min($grid.Count, 15); $i++) {
        $joined = ($grid[$i] -join '|')
        if ($joined -match '№|п/п') {
            $headerIdx = $i
            break
        }
    }

    $arms = @()

    if ($headerIdx -ge 0) {
        $header = $grid[$headerIdx]
        $colArm  = -1
        $colHost = -1
        $colIspdn = -1
        $colDesc = -1
        $colIp   = -1

        for ($c = 0; $c -lt $header.Count; $c++) {
            $h = ([string]$header[$c]).ToLower()
            if ($colArm  -lt 0 -and $h -match '№|п/п') { $colArm = $c }
            if ($colHost -lt 0 -and $h -match 'пк|компьютер|имя|host') { $colHost = $c }
            if ($colIspdn -lt 0 -and $h -match 'испдн|асу|кии|систем') { $colIspdn = $c }
            if ($colDesc -lt 0 -and $h -match 'описание|размещ|кабинет|функционал') { $colDesc = $c }
            if ($colIp   -lt 0 -and $h -match '^ip|ip\b|адрес') { $colIp = $c }
        }
        if ($colArm -lt 0) { $colArm = 0 }

        for ($i = $headerIdx + 1; $i -lt $grid.Count; $i++) {
            $row = $grid[$i]
            if (-not $row -or $row.Count -eq 0) { continue }

            $armRaw = ''
            if ($colArm -lt $row.Count) { $armRaw = ([string]$row[$colArm]).Trim() }
            if (-not $armRaw) { continue }
            if ($armRaw -notmatch '^\d+$') { continue }

            $hostName = ''
            if ($colHost -ge 0 -and $colHost -lt $row.Count) {
                $hostName = ([string]$row[$colHost]).Trim()
            }
            $desc = ''
            if ($colDesc -ge 0 -and $colDesc -lt $row.Count) {
                $desc = ([string]$row[$colDesc]).Trim()
            }
            $ispdn = ''
            if ($colIspdn -ge 0 -and $colIspdn -lt $row.Count) {
                $ispdn = ([string]$row[$colIspdn]).Trim()
            }

            $addrList = ''
            if ($colIp -ge 0 -and $colIp -lt $row.Count) {
                $addrList = ([string]$row[$colIp]).Trim()
                if ($addrList -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { $addrList = '' }
            }

            $arms += [pscustomobject]@{
                Arm         = [int]$armRaw
                Host        = $hostName
                Ispdn       = $ispdn
                Description = $desc
                IpList      = $addrList
                Source      = 'file'
            }
        }
    } else {
        # простой список хостов, номер по порядку
        $n = 0
        foreach ($row in $grid) {
            $val = ([string]($row -join ' ')).Trim()
            if (-not $val) { continue }
            if ($val -match '^\d+$') { continue }
            $n++
            $arms += [pscustomobject]@{
                Arm         = $n
                Host        = $val
                Ispdn       = ''
                Description = ''
                Source      = 'file'
            }
        }
    }

    # --- если имени хоста нет, пробуем собрать по шаблону
    $missing = @($arms | Where-Object { -not $_.Host })
    if ($missing.Count -gt 0) {
        Write-Log ("В списке нет имени ПК для {0} АРМ — собираю по шаблону «{1}»." -f $missing.Count, $Pattern) 'WARN'
        foreach ($a in $missing) {
            $a.Host = $Pattern -replace '\{0\}', $a.Arm
        }
    }

    # --- обогащение из AD
    if ($script:Cfg.UseAD) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $computers = Get-ADComputer -Filter * -Properties Description -ErrorAction Stop
            $byName = @{}
            foreach ($c in $computers) { $byName[$c.Name.ToLower()] = $c }

            foreach ($a in $arms) {
                $hit = $byName[$a.Host.ToLower()]
                if (-not $hit) {
                    $needle = ('{0}' -f $a.Arm)
                    $hit = $computers | Where-Object { $_.Name -match "(^|\D)0*$needle(\D|$)" } | Select-Object -First 1
                }
                if ($hit) {
                    $a.Host = $hit.Name
                    $a.Source = 'ad'
                }
            }
            Write-Log 'Список сопоставлен с Active Directory.' 'OK'
        } catch {
            Write-Log "AD недоступен: $($_.Exception.Message)" 'WARN'
        }
    }

    return $arms
}

#endregion

#region -------------------------------------------------------------- подготовка

function Initialize-Stage {
    Write-Step 'Подготовка общей папки'

    $stage = $script:Cfg.StageShare
    $localRoot = $PSScriptRoot

    if (-not $script:Cfg.DryRun) {
        if (-not (Test-Path -LiteralPath $stage)) {
            New-Item -ItemType Directory -Force -Path $stage | Out-Null
        }
    }

    $payload = @()

    if ($script:Cfg.InstallMode -eq 'Msi' -and $script:MsiPath) {
        $payload += [pscustomobject]@{ Local = $script:MsiPath; Name = (Split-Path $script:MsiPath -Leaf) }
    }
    foreach ($f in $script:DefFiles) {
        $payload += [pscustomobject]@{ Local = $f; Name = (Split-Path $f -Leaf) }
    }

    $runner = Join-Path $localRoot 'OvalRunner.ps1'
    if (Test-Path -LiteralPath $runner) {
        $payload += [pscustomobject]@{ Local = $runner; Name = 'OvalRunner.ps1' }
    } else {
        Write-Log 'OvalRunner.ps1 не найден рядом со скриптом — раскатка не сработает.' 'ERR'
    }

    foreach ($item in $payload) {
        $dst = Join-Path $stage $item.Name
        if ($script:Cfg.DryRun) {
            Write-Log ("[dry] копирование {0} -> {1}" -f $item.Name, $dst) 'INFO'
            continue
        }
        $size = (Get-Item -LiteralPath $item.Local).Length
        Write-Log ("Копирую {0} ({1:N1} МБ)..." -f $item.Name, ($size / 1MB))
        Copy-Item -LiteralPath $item.Local -Destination $dst -Force
        Write-Log ("  готово: {0}" -f $dst) 'OK'
    }

    $script:StagePayload = @($payload | ForEach-Object { $_.Name })
    Write-Log ("В общей папке {0} файлов." -f $script:StagePayload.Count) 'OK'
}

#endregion

#region -------------------------------------------------------------- транспорт

function Invoke-RemoteFileSystem {
    <#
        Выполняет действие над папкой на удалённом АРМ.
        Если заданы явные учётные данные — подключает временный PSDrive,
        иначе работает по UNC от текущего пользователя.
        В $Action передаётся путь к рабочей папке на хосте.
    #>
    param(
        [string]$Computer,
        [string]$RemoteDir,
        [scriptblock]$Action
    )

    $letter = $RemoteDir.Substring(0,1).ToUpper()
    $rel    = $RemoteDir.Substring(3)          # "C:\ScanOVAL" -> "ScanOVAL"
    $share  = '\\{0}\{1}$' -f $Computer, $letter

    if (-not $script:Cfg.Credential) {
        $root = Join-Path $share $rel
        if (-not (Test-Path -LiteralPath $root)) {
            New-Item -ItemType Directory -Force -Path $root | Out-Null
        }
        return (& $Action $root)
    }

    $name  = 'OVL' + (Get-Random -Minimum 10 -Maximum 99)
    $drive = $null
    try {
        $drive = New-PSDrive -Name $name -PSProvider FileSystem -Root $share `
                    -Credential $script:Cfg.Credential -Scope Script -ErrorAction Stop
        $root = Join-Path ($name + ':') $rel
        if (-not (Test-Path -LiteralPath $root)) {
            New-Item -ItemType Directory -Force -Path $root | Out-Null
        }
        return (& $Action $root)
    } finally {
        if ($drive) { Remove-PSDrive -Name $name -Scope Script -Force -ErrorAction SilentlyContinue }
    }
}

function Copy-PayloadToHost {
    param(
        [string]$Computer,
        [string]$StagePath,
        [string[]]$Names,
        [string]$RemoteDir
    )

    try {
        Invoke-RemoteFileSystem -Computer $Computer -RemoteDir $RemoteDir -Action {
            param($root)
            foreach ($n in $Names) {
                $src = Join-Path $StagePath $n
                if (-not (Test-Path -LiteralPath $src)) { continue }
                Copy-Item -LiteralPath $src -Destination (Join-Path $root $n) -Force
            }
        } | Out-Null
        return $true
    } catch {
        Write-Log ("{0}: копирование не удалось — {1}" -f $Computer, $_.Exception.Message) 'ERR'
        return $false
    }
}

function Invoke-PsExec {
    param(
        [string]$Computer,
        [string]$Arguments,
        [switch]$Interactive,
        [switch]$AsSystem,
        [switch]$Wait,
        [int]$TimeoutSec = 300
    )

    $exe = Find-PsExec
    if (-not $exe) { throw 'PsExec.exe не найден' }

    $psArgs = @("\\$Computer", '-accepteula', '-nobanner')
    if ($Interactive) { $psArgs += '-i' }
    if ($AsSystem)    { $psArgs += '-s' }
    if (-not $Wait) { $psArgs += '-d' }
    $psArgs += $Arguments

    $log = Join-Path $script:Cfg.CollectDir ("psexec_{0}.log" -f $Computer)
    $proc = Start-Process -FilePath $exe -ArgumentList $psArgs -NoNewWindow -PassThru -RedirectStandardOutput $log -RedirectStandardError ($log + '.err')
    if ($Wait) {
        $null = $proc.WaitForExit($TimeoutSec * 1000)
    }
    return $proc
}

function Install-ScanOval {
    param([string]$Computer)

    $remoteDir = $script:Cfg.RemoteWorkDir
    $msiName = Split-Path $script:MsiPath -Leaf

    if ($script:Cfg.InstallMode -eq 'Portable') {
        Write-Log ("{0}: portable-режим, установка не требуется" -f $Computer)
        return $true
    }

    $msiArgs = "/i `"$remoteDir\$msiName`" /qn /norestart /l*v `"$remoteDir\install.log`""

    try {
        switch ($script:Cfg.Transport) {
            'PsExec' {
                $null = Invoke-PsExec -Computer $Computer -Arguments "msiexec.exe $msiArgs" -Wait -TimeoutSec 600
            }
            'WinRM' {
                $sess = New-CimSession -ComputerName $Computer -Credential $script:Cfg.Credential -ErrorAction Stop
                $null = Invoke-CimMethod -CimSession $sess -ClassName Win32_Process -MethodName Create -Arguments @{
                    CommandLine = "msiexec.exe $msiArgs"
                }
                Remove-CimSession $sess
            }
            default {
                Write-Log ("{0}: установка пропущена (транспорт {1})" -f $Computer, $script:Cfg.Transport) 'WARN'
            }
        }
        return $true
    } catch {
        Write-Log ("{0}: установка не удалась — {1}" -f $Computer, $_.Exception.Message) 'ERR'
        return $false
    }
}

function Get-LoggedOnUser {
    param([string]$Computer)
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ComputerName $Computer -ErrorAction Stop
        if ($cs.UserName) { return $cs.UserName }
    } catch { }
    return $null
}

function Get-HostIp {
    <#
        IP выключенной машины: только DNS, с жёстким таймаутом.
        Раньше здесь был Test-Connection, и на неразрешимом имени он мог
        висеть минутами — на 38 АРМ это часы простоя.
        При нескольких адресах предпочитается тот, что в подсети рабочей
        машины (иначе у ПК с VPN или VirtualBox первым окажется служебный).
    #>
    param([string]$Computer, [int]$TimeoutMs = 3000)

    try {
        $task = [System.Net.Dns]::GetHostAddressesAsync($Computer)
        if (-not $task.Wait($TimeoutMs)) { return '' }

        $addrs = @($task.Result |
                   Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
                   ForEach-Object { $_.IPAddressToString })

        if ($addrs.Count -eq 0) { return '' }
        if ($addrs.Count -eq 1) { return $addrs[0] }

        $myPrefixes = @()
        try {
            $myPrefixes = @([System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName()) |
                Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
                ForEach-Object { ($_.IPAddressToString -split '\.')[0..2] -join '.' })
        } catch { }

        foreach ($ip in $addrs) {
            $prefix = ($ip -split '\.')[0..2] -join '.'
            if ($myPrefixes -contains $prefix) { return $ip }
        }
        return $addrs[0]
    } catch {
        return ''
    }
}

#endregion

#region ------------------------------------------------------------- сканирование

function New-JobFile {
    param(
        [string]$Computer,
        [pscustomobject]$Arm,
        [string]$LocalJobPath
    )

    $defs = @()
    foreach ($f in $script:DefFiles) {
        $name = Split-Path $f -Leaf
        if ($script:Cfg.XmlFromShare) {
            $defs += (Join-Path $script:Cfg.StageShare $name)
        } else {
            $defs += (Join-Path $script:Cfg.RemoteWorkDir $name)
        }
    }

    $reportName = Expand-Name -Template $script:Cfg.ReportTemplate -Arm $Arm

    $job = [pscustomobject]@{
        Arm          = $reportName
        ArmNumber    = $Arm.Arm
        Computer     = $Computer
        OutDir       = (Join-Path $script:Cfg.RemoteWorkDir 'out')
        Definitions  = $defs
        TimeoutMin   = $script:Cfg.TimeoutMin
        DumpUi       = $false
        ReportFile   = (Get-SafeFileName $reportName) + '.html'
    }

    $json = $job | ConvertTo-Json -Depth 5
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($LocalJobPath, $json, $utf8)
}

function Start-RemoteScan {
    param(
        [string]$Computer,
        [pscustomobject]$Arm
    )

    $remoteDir = $script:Cfg.RemoteWorkDir
    $jobLocal  = Join-Path $script:Cfg.CollectDir ("job_{0}.json" -f $Computer)

    # --- чистим следы прошлой попытки.
    # Без этого старый status.txt с «FAILED» заставляет скрипт решить, что агент
    # уже упал, и следующая попытка стартует через секунду, накладываясь на живую.
    if (-not $script:Cfg.DryRun) {
        try {
            $outDir = Join-Path $remoteDir 'out'
            Invoke-RemoteFileSystem -Computer $Computer -RemoteDir $outDir -Action {
                param($root)
                foreach ($f in @('status.txt', 'runner.log')) {
                    $p = Join-Path $root $f
                    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
                }
                Get-ChildItem -LiteralPath $root -Filter '*.html' -File -ErrorAction SilentlyContinue |
                    Remove-Item -Force -ErrorAction SilentlyContinue
            } | Out-Null
        } catch {
            Write-Log ("{0}: не удалось очистить прошлые результаты — {1}" -f $Computer, $_.Exception.Message) 'WARN'
        }

        # зависший ScanOVAL от прошлой попытки блокирует запуск нового экземпляра
        if ($script:Cfg.Transport -eq 'PsExec') {
            try { $null = Invoke-PsExec -Computer $Computer -Arguments 'taskkill /IM ScanOVAL.exe /F' -Wait -TimeoutSec 60 } catch { }
            Start-Sleep -Seconds 2
        }
    }

    New-JobFile -Computer $Computer -Arm $Arm -LocalJobPath $jobLocal

    # job.json кладём на хост
    Invoke-RemoteFileSystem -Computer $Computer -RemoteDir $remoteDir -Action {
        param($root)
        Copy-Item -LiteralPath $jobLocal -Destination (Join-Path $root 'job.json') -Force
    } | Out-Null

    $psCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$remoteDir\OvalRunner.ps1`" -Job `"$remoteDir\job.json`""

    switch ($script:Cfg.Transport) {
        'PsExec' {
            # -i: запуск в сессии пользователя, иначе окно ScanOVAL некуда вывести.
            # -s добавляется только с -AgentAsSystem; по умолчанию процесс идёт
            # под той учётной записью, из-под которой запущен сам скрипт.
            $null = Invoke-PsExec -Computer $Computer -Arguments $psCmd -Interactive -AsSystem:$script:Cfg.AgentAsSystem -Wait:$false
            $how = 'PsExec -i'
            if ($script:Cfg.AgentAsSystem) { $how = 'PsExec -i -s' }
            Write-Log ("{0}: сканирование запущено ({1})" -f $Computer, $how) 'OK'
        }
        'WinRM' {
            $user = Get-LoggedOnUser -Computer $Computer
            if (-not $user) {
                throw 'нет пользователя в сессии — GUI-запуск невозможен'
            }
            $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ("-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$remoteDir\OvalRunner.ps1`" -Job `"$remoteDir\job.json`"")
            $princ   = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
            $sett    = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes ($script:Cfg.TimeoutMin + 30))
            Register-ScheduledTask -TaskName 'ScanOVAL-Fleet' -Action $action -Principal $princ -Settings $sett -ComputerName $Computer -Force -ErrorAction Stop | Out-Null
            Start-ScheduledTask -TaskName 'ScanOVAL-Fleet' -ComputerName $Computer -ErrorAction Stop
            Write-Log ("{0}: задача запущена под {1}" -f $Computer, $user) 'OK'
        }
        default { throw "Транспорт $($script:Cfg.Transport) не поддерживает удалённый запуск" }
    }
}

function Wait-RemoteScan {
    param(
        [string]$Computer,
        [pscustomobject]$Arm,
        [int]$TimeoutMin
    )

    $reportName = (Get-SafeFileName (Expand-Name -Template $script:Cfg.ReportTemplate -Arm $Arm)) + '.html'
    $outDir     = Join-Path $script:Cfg.RemoteWorkDir 'out'
    $deadline   = (Get-Date).AddMinutes($TimeoutMin)
    $started    = Get-Date
    $tick       = 0
    $done       = $false

    while ((Get-Date) -lt $deadline) {
        $state = Invoke-RemoteFileSystem -Computer $Computer -RemoteDir $outDir -Action {
            param($root)
            $r = @{ Report = $false; Status = '' }
            if (Test-Path -LiteralPath (Join-Path $root $reportName)) { $r.Report = $true }
            $sf = Join-Path $root 'status.txt'
            if (Test-Path -LiteralPath $sf) {
                $r.Status = (Get-Content -LiteralPath $sf -Raw -ErrorAction SilentlyContinue)
            }
            return $r
        }

        if ($state.Report) {
            Start-Sleep -Seconds 2   # дать программе дописать файл
            return [pscustomobject]@{ Ok = $true; Reason = '' }
        }
        if ($state.Status -match 'FAILED') {
            return [pscustomobject]@{ Ok = $false; Reason = ('агент сообщил об ошибке: ' + $state.Status.Trim()) }
        }

        # чтобы не казалось, что скрипт завис: раз в минуту напоминаем о себе
        $tick++
        if ($tick % 6 -eq 0) {
            $waited = [int]((Get-Date) - $started).TotalMinutes
            $st = 'работает'
            if ($state.Status) { $st = $state.Status.Trim() }
            Write-Log ("{0}: ждём отчёт, прошло {1} мин из {2} (статус агента: {3})" -f $Computer, $waited, $TimeoutMin, $st)
        }

        Start-Sleep -Seconds 10
    }
    return [pscustomobject]@{ Ok = $false; Reason = ("отчёт не появился за $TimeoutMin мин") }
}

function Invoke-FleetScan {
    Write-Step 'Сканирование АРМ'

    $online = @($script:Arms | Where-Object { $_.Online })

    if ($script:Cfg.DryRun) {
        foreach ($a in $online) {
            Write-Log ("[dry] {0} ({1}) — запуск агента" -f $a.Host, $a.Arm)
        }
        return
    }

    foreach ($a in $online) {
        Write-Log ("--- {0} ({1}) ---" -f $a.Host, (Expand-Name -Template $script:Cfg.ReportTemplate -Arm $a))

        $attempts = $script:Cfg.ScanAttempts
        $done = $false

        for ($att = 1; $att -le $attempts; $att++) {
            if ($att -gt 1) {
                Write-Log ("{0}: повторная попытка {1} из {2} (окно могли закрыть или программа не запустилась)" -f $a.Host, $att, $attempts) 'WARN'
                Start-Sleep -Seconds 15
            }

            try {
                Start-RemoteScan -Computer (Get-ArmTarget -Arm $a) -Arm $a
                $res = Wait-RemoteScan -Computer (Get-ArmTarget -Arm $a) -Arm $a -TimeoutMin $script:Cfg.TimeoutMin
                if ($res.Ok) {
                    $a.ScanStatus = 'OK'
                    Write-Log ("{0}: отчёт получен" -f $a.Host) 'OK'
                    $done = $true
                    break
                }
                $a.ScanStatus = 'FAILED'
                Write-Log ("{0}: {1}" -f $a.Host, $res.Reason) 'ERR'
            } catch {
                $a.ScanStatus = 'ERROR'
                Write-Log ("{0}: {1}" -f $a.Host, $_.Exception.Message) 'ERR'
            }
        }

        if (-not $done) {
            Write-Log ("{0}: все {1} попытки не удались" -f $a.Host, $attempts) 'ERR'
        }

        # чистим задачу
        if ($script:Cfg.Transport -eq 'WinRM') {
            try { Unregister-ScheduledTask -TaskName 'ScanOVAL-Fleet' -ComputerName (Get-ArmTarget -Arm $a) -Confirm:$false -ErrorAction SilentlyContinue } catch { }
        }
    }
}

#endregion

#region ---------------------------------------------------------------- раскатка

function Get-ArmTarget {
    <#
        Адрес для подключения к АРМ: IP из списка, если он заполнен,
        иначе имя компьютера. Имена в этой сети иногда разрешаются
        в чужие адреса, поэтому IP надёжнее.
    #>
    param([pscustomobject]$Arm)

    if ($Arm -and $Arm.PSObject.Properties['IpList'] -and $Arm.IpList) { return [string]$Arm.IpList }
    if ($Arm) { return [string]$Arm.Host }
    return ''
}

function Test-TargetName {
    <#
        Проверяет, годится ли адрес для UNC-пути.
        В списках из Excel встречаются невидимые символы (неразрывный пробел,
        нулевой ширины), из-за которых \\имя\C$ даёт «Путь имеет недопустимую
        форму» — сообщение, по которому ничего не понять.
        Возвращает текст проблемы или пустую строку.
    #>
    param([string]$Target)

    if (-not $Target) { return 'пустой адрес' }

    if ($Target -match '^\d{1,3}(\.\d{1,3}){3}$') { return '' }

    if ($Target -match '^[A-Za-z0-9][A-Za-z0-9._-]*$') { return '' }

    $bad = @()
    foreach ($ch in $Target.ToCharArray()) {
        $code = [int]$ch
        if ($code -lt 32 -or $code -gt 126) {
            $bad += ('U+{0:X4}' -f $code)
        } elseif ($ch -match '[^A-Za-z0-9._-]') {
            $bad += ("'" + $ch + "'")
        }
    }

    return ('недопустимые символы: ' + ($bad -join ' '))
}

function Repair-SmbAccess {
    <#
        Пытается включить SMB на машине, у которой закрыт порт 445.
        Работает через RPC (порт 135): если он открыт, можно поднять службу
        «Сервер», включить правила файрвола «Общий доступ к файлам и принтерам»
        и перевести профиль сети в частный.

        Без 445 раскатка через C$ и сбор отчётов невозможны, а другого пути
        к машине у скрипта нет. Поэтому это не «починка ради галочки»,
        а единственный способ дотянуться.

        Возвращает текст: что удалось и что нет.
    #>
    param([string]$Target)

    if (-not (Test-TcpPort -Computer $Target -Port 135 -TimeoutMs 2000)) {
        return 'машина не отвечает и по RPC (135) — выключена или RPC заблокирован'
    }

    $done = @()

    # 1) служба «Сервер» — она держит общие ресурсы и порт 445
    try {
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='LanmanServer'" -ComputerName $Target -ErrorAction Stop
        if ($svc) {
            if ($svc.StartMode -eq 'Disabled') {
                $c = Invoke-CimMethod -InputObject $svc -MethodName ChangeStartMode -Arguments @{ StartMode = 'Automatic' } -ErrorAction Stop
                if ($c.ReturnValue -eq 0) { $done += 'служба «Сервер»: автозапуск включён' }
            }
            if ($svc.State -ne 'Running') {
                $r = Invoke-CimMethod -InputObject $svc -MethodName StartService -ErrorAction Stop
                if ($r.ReturnValue -eq 0) { $done += 'служба «Сервер» запущена' }
                else { $done += ('служба «Сервер»: код ' + $r.ReturnValue) }
            } else {
                $done += 'служба «Сервер» уже работала'
            }
        }
    } catch {
        $done += ('служба «Сервер»: ' + $_.Exception.Message)
    }

    # 2) правила файрвола для общего доступа к файлам и принтерам
    try {
        $cmd = 'netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=Yes'
        $p = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd } -ComputerName $Target -ErrorAction Stop
        if ($p.ReturnValue -eq 0) { $done += 'правила файрвола включены' }
        else { $done += ('файрвол: код ' + $p.ReturnValue) }
    } catch {
        $done += ('файрвол: ' + $_.Exception.Message)
    }

    # 3) профиль сети: на «Общедоступной» правила файрвола не действуют.
    # Доменную категорию можно ставить только машине в домене и только если
    # контроллер домена доступен. Иначе — частная. Поэтому: определяем
    # членство в домене, затем пробуем доменную с откатом на частную.
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ComputerName $Target -ErrorAction Stop
        $inDomain = [bool]$cs.PartOfDomain
        $domainName = ''
        if ($inDomain -and $cs.Domain) { $domainName = [string]$cs.Domain }

        if ($inDomain) {
            $cmd = 'powershell -NoProfile -Command "try { Set-NetConnectionProfile -NetworkCategory DomainAuthenticated -ErrorAction Stop } catch { Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue }"'
            $done += ("машина в домене {0} — профиль в доменный, при недоступности контроллера в частный" -f $domainName)
        } else {
            $cmd = 'powershell -NoProfile -Command "Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue"'
            $done += 'машина вне домена — профиль в частный'
        }

        $p = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd } -ComputerName $Target -ErrorAction Stop
        if ($p.ReturnValue -eq 0) { $done += 'команда смены профиля отправлена' }
        else { $done += ('профиль сети: код ' + $p.ReturnValue) }
    } catch {
        $done += ('профиль сети: ' + $_.Exception.Message)
    }

    return ($done -join '; ')
}

function Deploy-Fleet {
    Write-Step 'Раскатка и проверка доступности'

    $stage = $script:Cfg.StageShare
    $names = $script:StagePayload

    foreach ($a in $script:Arms) {
        $c = $a.Host
        $addrShown = $c
        if ($a.PSObject.Properties['IpList'] -and $a.IpList) { $addrShown = $a.IpList }
        Write-Log ("--- {0} [{1}] ({2}) ---" -f $c, $addrShown, (Expand-Name -Template $script:Cfg.ReportTemplate -Arm $a))

        # если в списке есть IP — подключаемся по нему: имена в этой сети
        # иногда разрешаются в чужие адреса
        $target = $c
        if ($a.PSObject.Properties['IpList'] -and $a.IpList) { $target = $a.IpList }

        # проверяем адрес до обращения к нему: иначе ошибка будет нечитаемой
        $badName = Test-TargetName -Target $target
        if ($badName) {
            $a.Online = $false
            $a.DeployStatus = 'BADNAME'
            Write-Log ("{0}: адрес «{1}» не годится для сети — {2}. Пропускаю." -f $c, $target, $badName) 'ERR'
            continue
        }

        $peer = Get-TcpPeerAddress -Computer $target -Port 445

        if (-not $peer -and $script:Cfg.RepairSmb) {
            Write-Log ("{0}: порт 445 закрыт — пробую включить SMB через RPC" -f $c) 'WARN'
            $rep = Repair-SmbAccess -Target $target
            Write-Log ("{0}: {1}" -f $c, $rep) 'WARN'
            Start-Sleep -Seconds 5
            $peer = Get-TcpPeerAddress -Computer $target -Port 445
            if ($peer) { Write-Log ("{0}: порт 445 открылся" -f $c) 'OK' }
        }

        if (-not $peer -and $target -ne $c) {
            Write-Log ("{0}: по адресу {1} не отвечает, пробую по имени" -f $c, $target) 'WARN'
            $peer = Get-TcpPeerAddress -Computer $c -Port 445
            if ($peer) { $target = $c }
        }

        if (-not $peer) {
            $a.Online = $false
            $a.DeployStatus = 'OFFLINE'
            # для выключенной машины адрес всё равно нужен — пробуем DNS
            $a.IP = Get-HostIp -Computer $c
            Write-Log ("{0} ({1}): порт 445 закрыт — АРМ недоступен" -f $c, $a.IP) 'WARN'
            continue
        }

        $a.IP = $peer

        # --- проверка личности: подключились к той машине, что в списке?
        $realName = Get-RemoteComputerName -Target $target
        if ($realName) {
            $a | Add-Member -NotePropertyName RealName -NotePropertyValue $realName -Force
            if ($realName -ne $c) {
                $a.Online = $false
                $a.DeployStatus = 'WRONGHOST'
                Write-Log ("{0}: ПОДМЕНА — по адресу {1} отвечает компьютер «{2}», а в списке «{3}». Пропускаю." -f $c, $peer, $realName, $c) 'ERR'
                continue
            }
            Write-Log ("{0}: имя на машине совпало ({1})" -f $c, $realName)
        } else {
            Write-Log ("{0}: не удалось узнать имя машины — продолжаю без проверки" -f $c) 'WARN'
        }

        if ($script:Cfg.DryRun) {
            $a.Online = $true
            $a.DeployStatus = 'DRY'
            Write-Log ("[dry] копирование и установка на {0} ({1})" -f $c, $a.IP)
            continue
        }

        $copied = Copy-PayloadToHost -Computer $target -StagePath $stage -Names $names -RemoteDir $script:Cfg.RemoteWorkDir
        if (-not $copied) {
            $a.Online = $false
            $a.DeployStatus = 'COPYFAIL'
            continue
        }

        $null = Install-ScanOval -Computer $target
        $a.Online = $true
        $a.DeployStatus = 'OK'
        Write-Log ("{0}: дистрибутив разложен" -f $c) 'OK'
    }

    $bad = @($script:Arms | Where-Object { -not $_.Online })
    if ($bad.Count -gt 0) {
        Write-Log ("Недоступно АРМ: {0} — их нужно доснять отдельно." -f $bad.Count) 'WARN'
    }
}

#endregion

#region ------------------------------------------------------------------ сбор

function Collect-Results {
    Write-Step 'Сбор отчётов'

    $dest = $script:Cfg.CollectDir
    $ok = 0; $fail = 0

    foreach ($a in $script:Arms) {
        if (-not $a.Online) { continue }

        $reportName = (Get-SafeFileName (Expand-Name -Template $script:Cfg.ReportTemplate -Arm $a)) + '.html'
        $outDir     = Join-Path $script:Cfg.RemoteWorkDir 'out'

        $got = $false
        try {
            $got = Invoke-RemoteFileSystem -Computer (Get-ArmTarget -Arm $a) -RemoteDir $outDir -Action {
                param($root)

                # логи и статус забираем всегда: они нужны как раз тогда, когда отчёта нет
                $rlog = Join-Path $root 'runner.log'
                if (Test-Path -LiteralPath $rlog) {
                    Copy-Item -LiteralPath $rlog -Destination (Join-Path $dest ("runner_{0}.log" -f $a.Host)) -Force
                }
                $stf = Join-Path $root 'status.txt'
                if (Test-Path -LiteralPath $stf) {
                    Copy-Item -LiteralPath $stf -Destination (Join-Path $dest ("status_{0}.txt" -f $a.Host)) -Force
                }

                $src = Join-Path $root $reportName
                if (-not (Test-Path -LiteralPath $src)) { return $false }
                Copy-Item -LiteralPath $src -Destination (Join-Path $dest $reportName) -Force
                return $true
            }
        } catch {
            Write-Log ("{0}: копирование отчёта не удалось — {1}" -f $a.Host, $_.Exception.Message) 'ERR'
        }

        if ($got) {
            $a.Collected  = $true
            $a.ReportFile = $reportName
            $ok++
            Write-Log ("{0}: {1}" -f $a.Host, $reportName) 'OK'
        } else {
            $a.Collected = $false
            $fail++
            Write-Log ("{0}: отчёт не найден" -f $a.Host) 'WARN'
        }
    }

    Write-Log ("Собрано {0}, не собрано {1}" -f $ok, $fail) 'OK'
}

#endregion

#region --------------------------------------------------------------- упаковка

function ConvertTo-HtmlSafe {
    param([string]$Text)
    if (-not $Text) { return '' }
    return ($Text -replace '&', '&amp;' -replace '<', '&lt;' -replace '>', '&gt;' -replace '"', '&quot;')
}

function Build-Mapping {
    <#
        Таблица сопоставления: какой ПК — какой АРМ, его IP и как отчёт называется
        по Инструкции. Чтобы не путаться при подписании акта.
        Два файла: CSV (для работы) и HTML (распечатать и подписать).
    #>
    param([string]$OutDir)

    $rows = @()
    foreach ($a in ($script:Arms | Sort-Object Arm)) {
        $status = 'снят'
        if (-not $a.Online) { $status = 'нет связи' }
        elseif (-not $a.Collected) { $status = 'отчёт не сформирован' }

        $reportName = ''
        if ($a.Collected -and $a.ReportFile) {
            $reportName = $a.ReportFile
        } else {
            $reportName = (Get-SafeFileName (Expand-Name -Template $script:Cfg.ReportTemplate -Arm $a)) + '.html'
        }

        $st = $null
        if ($a.Collected -and $a.ReportFile) {
            $st = Get-ReportStats -Path (Join-Path $script:Cfg.CollectDir $a.ReportFile)
        }
        $crit = 0; $high = 0; $med = 0; $low = 0; $total = 0
        if ($st) {
            $crit = $st.Critical
            $high = $st.High
            $med  = $st.Medium
            $low  = $st.Low
            $total = $st.Count
        }

        # проверка личности: совпало ли имя на машине с тем, что в списке
        $realName = ''
        if ($a.PSObject.Properties['RealName'] -and $a.RealName) { $realName = [string]$a.RealName }

        $check = 'не проверено'
        if ($realName) {
            if ($realName -eq $a.Host) { $check = 'совпало' } else { $check = 'ПОДМЕНА' }
        }
        if ($a.PSObject.Properties['DeployStatus'] -and $a.DeployStatus -eq 'WRONGHOST') { $check = 'ПОДМЕНА' }

        $rows += [pscustomobject]@{
            '№ АРМ'      = $a.Arm
            'Имя ПК'     = $a.Host
            'Имя на машине' = $realName
            'IP'         = $a.IP
            'ИСПДн'      = $a.Ispdn
            'Размещение' = $a.Description
            'Имя отчёта' = $reportName
            'Крит.'      = $crit
            'Выс.'       = $high
            'Сред.'      = $med
            'Низ.'       = $low
            'Всего'      = $total
            'Проверка'   = $check
            'Статус'     = $status
            'Подпись'    = ''
        }
    }

    # --- CSV для работы
    $csv = Join-Path $OutDir 'Сопоставление АРМ.csv'
    $rows | Export-Csv -LiteralPath $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    Write-Log ("Сопоставление: $csv") 'OK'

    # --- HTML для печати
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html>')
    [void]$sb.AppendLine('<html lang="ru"><head><meta charset="utf-8">')
    [void]$sb.AppendLine('<title>Сопоставление АРМ</title>')
    [void]$sb.AppendLine('<style>')
    [void]$sb.AppendLine('body{font-family:"Times New Roman",serif;font-size:12pt;margin:24px;color:#000}')
    [void]$sb.AppendLine('h1{font-size:14pt;margin:0 0 4px 0}')
    [void]$sb.AppendLine('p.sub{margin:0 0 16px 0;font-size:11pt}')
    [void]$sb.AppendLine('table{border-collapse:collapse;width:100%}')
    [void]$sb.AppendLine('th,td{border:1px solid #000;padding:4px 6px;font-size:10.5pt;vertical-align:top}')
    [void]$sb.AppendLine('th{background:#e8e8e8;text-align:left}')
    [void]$sb.AppendLine('td.c{text-align:center}')
    [void]$sb.AppendLine('tr.bad td{color:#a00}')
    [void]$sb.AppendLine('@media print{body{margin:8mm} @page{size:A4 landscape;margin:8mm}}')
    [void]$sb.AppendLine('</style></head><body>')

    [void]$sb.AppendLine(('<h1>Сопоставление АРМ: имя компьютера, IP и имя отчёта</h1>'))
    [void]$sb.AppendLine(('<p class="sub">{0} &nbsp;|&nbsp; сформировано {1}</p>' -f
        (ConvertTo-HtmlSafe $script:Cfg.OrgName), (Get-Date -Format 'dd.MM.yyyy HH:mm')))

    [void]$sb.AppendLine('<table><thead><tr>')
    foreach ($h in @('№ АРМ', 'Имя ПК', 'IP', 'ИСПДн', 'Размещение', 'Имя отчёта ScanOVAL', 'Крит.', 'Выс.', 'Сред.', 'Низ.', 'Всего', 'Проверка', 'Статус', 'Подпись')) {
        [void]$sb.AppendLine(('<th>{0}</th>' -f (ConvertTo-HtmlSafe $h)))
    }
    [void]$sb.AppendLine('</tr></thead><tbody>')

    foreach ($r in $rows) {
        $cls = ''
        if ($r.'Статус' -ne 'снят' -or $r.'Проверка' -eq 'ПОДМЕНА') { $cls = ' class="bad"' }
        [void]$sb.AppendLine(('<tr{0}>' -f $cls))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f $r.'№ АРМ'))
        [void]$sb.AppendLine(('<td>{0}</td>' -f (ConvertTo-HtmlSafe $r.'Имя ПК')))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f (ConvertTo-HtmlSafe $r.IP)))
        [void]$sb.AppendLine(('<td>{0}</td>' -f (ConvertTo-HtmlSafe $r.'ИСПДн')))
        [void]$sb.AppendLine(('<td>{0}</td>' -f (ConvertTo-HtmlSafe $r.'Размещение')))
        [void]$sb.AppendLine(('<td>{0}</td>' -f (ConvertTo-HtmlSafe $r.'Имя отчёта')))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f $r.'Крит.'))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f $r.'Выс.'))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f $r.'Сред.'))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f $r.'Низ.'))
        [void]$sb.AppendLine(('<td class="c"><b>{0}</b></td>' -f $r.'Всего'))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f (ConvertTo-HtmlSafe $r.'Проверка')))
        [void]$sb.AppendLine(('<td class="c">{0}</td>' -f (ConvertTo-HtmlSafe $r.'Статус')))
        [void]$sb.AppendLine('<td style="width:80px"></td>')
        [void]$sb.AppendLine('</tr>')
    }

    [void]$sb.AppendLine('</tbody></table>')
    [void]$sb.AppendLine(('<p class="sub">Всего АРМ: {0}. Снято отчётов: {1}.</p>' -f
        $rows.Count, @($rows | Where-Object { $_.'Статус' -eq 'снят' }).Count))
    [void]$sb.AppendLine('</body></html>')

    $html = Join-Path $OutDir 'Сопоставление АРМ.html'
    $utf8bom = New-Object System.Text.UTF8Encoding($true)
    [System.IO.File]::WriteAllText($html, $sb.ToString(), $utf8bom)
    Write-Log ("Сопоставление для печати: $html") 'OK'
}

function Build-Act {
    <#
        АКТ выполненных работ по форме Инструкции (раздел 4).
        Один акт на каждую ИСПДн. Формат RTF — открывается в Word,
        правится и подписывается без конвертации.
        Число уязвимостей берётся из реальных отчётов ScanOVAL.
    #>
    param([string]$OutDir)

    $scanned = @($script:Arms | Where-Object { $_.Collected })
    if ($scanned.Count -eq 0) {
        Write-Log 'Нет собранных отчётов — акт не формируется.' 'WARN'
        return
    }

    # АРМ может иметь доступ к нескольким системам (в списке они через запятую).
    # Такой АРМ попадает в акт каждой системы, где он указан.
    $bySystem = @{}
    foreach ($a in $scanned) {
        $systems = @()
        if ($a.Ispdn) {
            $systems = @($a.Ispdn -split '[,;/]' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
        }
        if ($systems.Count -eq 0) { $systems = @('ИСПДн не указана') }

        foreach ($s in $systems) {
            if (-not $bySystem.ContainsKey($s)) {
                $bySystem[$s] = New-Object System.Collections.ArrayList
            }
            [void]$bySystem[$s].Add($a)
        }
    }

    $made = 0

    foreach ($ispdn in ($bySystem.Keys | Sort-Object)) {
        $rows  = @($bySystem[$ispdn])

        $sumCrit = 0; $sumHigh = 0; $sumMed = 0; $sumLow = 0; $sumAll = 0

        foreach ($r in $rows) {
            $st = Get-ReportStats -Path (Join-Path $script:Cfg.CollectDir $r.ReportFile)
            $r | Add-Member -NotePropertyName VulnCount -NotePropertyValue $st.Count    -Force
            $r | Add-Member -NotePropertyName Crit      -NotePropertyValue $st.Critical -Force
            $r | Add-Member -NotePropertyName High      -NotePropertyValue $st.High     -Force
            $r | Add-Member -NotePropertyName Med       -NotePropertyValue $st.Medium   -Force
            $r | Add-Member -NotePropertyName Low       -NotePropertyValue $st.Low      -Force
            $sumCrit += $st.Critical
            $sumHigh += $st.High
            $sumMed  += $st.Medium
            $sumLow  += $st.Low
            $sumAll  += $st.Count
        }

        $conclusion = 'положительное — уязвимостей на АРМ не выявлено'
        if ($sumAll -gt 0) {
            $conclusion = 'отрицательное — выявлены уязвимости, требуется устранение'
        }

        $L = New-Object System.Collections.ArrayList
        [void]$L.Add('УТВЕРЖДАЮ')
        [void]$L.Add('')
        [void]$L.Add(('Руководитель ' + $script:Cfg.OrgName + ' ____________________'))
        [void]$L.Add('Подпись, печать')
        [void]$L.Add('')
        [void]$L.Add('АКТ')
        [void]$L.Add('выполненных работ по анализу защищенности')
        [void]$L.Add($ispdn)
        [void]$L.Add($script:Cfg.OrgName)
        [void]$L.Add('')
        [void]$L.Add(('г. Нижний Новгород' + "`t`t" + (Get-Date -Format 'dd.MM.yyyy')))
        [void]$L.Add('')
        [void]$L.Add('В соответствии с приказом министерства здравоохранения Нижегородской области')
        [void]$L.Add('от ________ № ________ выполнены работы по анализу защищенности')
        [void]$L.Add(('информационной системы «' + $ispdn + '» в соответствии с Методикой ФСТЭК России от 25.11.2025.'))
        [void]$L.Add('')
        [void]$L.Add('Работы выполнены сертифицированным средством ФСТЭК России ScanOVAL.')
        [void]$L.Add('')
        [void]$L.Add('1. Сбор исходной информации и инвентаризация. Обследованы следующие АРМ:')
        [void]$L.Add('')
        [void]$L.Add(('№ АРМ' + "`t" + 'Имя ПК' + "`t" + 'Размещение' + "`t" + 'Крит.' + "`t" + 'Выс.' + "`t" + 'Сред.' + "`t" + 'Низ.' + "`t" + 'Всего'))
        foreach ($r in ($rows | Sort-Object Arm)) {
            [void]$L.Add(('АРМ №' + $r.Arm + "`t" + $r.Host + "`t" + $r.Description + "`t" + $r.Crit + "`t" + $r.High + "`t" + $r.Med + "`t" + $r.Low + "`t" + $r.VulnCount))
        }
        [void]$L.Add('')
        [void]$L.Add(('Всего обследовано АРМ: ' + $rows.Count + '.'))
        [void]$L.Add(('Выявлено уязвимостей: критических — ' + $sumCrit + ', высокого уровня — ' + $sumHigh + ', среднего — ' + $sumMed + ', низкого — ' + $sumLow + '. Всего: ' + $sumAll + '.'))
        [void]$L.Add('')
        [void]$L.Add('2. Первичный анализ уязвимостей: внутреннее сканирование (С2) выполнено')
        [void]$L.Add('локально на каждом АРМ с использованием учётной записи администратора,')
        [void]$L.Add('с загруженным полным списком уязвимостей ФСТЭК (AllForFSTEC, части 1 и 2).')
        [void]$L.Add('')
        [void]$L.Add('3. Оценка критичности выявленных уязвимостей и рекомендации по устранению:')
        [void]$L.Add('отчёты ScanOVAL по каждому АРМ прилагаются, содержат уровни опасности,')
        [void]$L.Add('количество уязвимостей по уровням и подробные сведения по каждой уязвимости.')
        [void]$L.Add('')
        [void]$L.Add('4. Повторный анализ уязвимостей после реализации мер защиты информации')
        [void]$L.Add('проводится после устранения выявленных уязвимостей.')
        [void]$L.Add('')
        [void]$L.Add(('Заключение по результатам анализа: ' + $conclusion + '.'))
        [void]$L.Add('')
        [void]$L.Add('')
        [void]$L.Add('Работы выполнил: ____________________ / ____________________')
        [void]$L.Add('')
        [void]$L.Add('Приложение: отчёты ScanOVAL на каждом АРМ (формат HTML), ' + $rows.Count + ' шт.')

        $rtf = New-Object System.Text.StringBuilder
        [void]$rtf.Append("{\rtf1\ansi\deff0{\fonttbl{\f0 Times New Roman;}}`r`n\f0\fs24`r`n")
        foreach ($line in $L) {
            [void]$rtf.Append((ConvertTo-RtfText $line))
            [void]$rtf.Append("\par`r`n")
        }
        [void]$rtf.Append('}')

        $fname = (Get-SafeFileName ('АКТ ' + $ispdn)) + '.rtf'
        $path  = Join-Path $OutDir $fname
        [System.IO.File]::WriteAllText($path, $rtf.ToString(), [System.Text.Encoding]::ASCII)
        $made++
        Write-Log ("АКТ: {0} (уязвимостей: {1}, из них критических: {2})" -f $fname, $sumAll, $sumCrit) 'OK'
    }

    Write-Log ("Актов сформировано: {0}" -f $made) 'OK'
}

function New-OvalZip {
    <#
        Zip без дублей записей. CreateFromDirectory падает, если файл уже есть,
        поэтому архив пересоздаём, а при повторной упаковке в ту же папку
        (сбор + упаковка за один запуск) старый просто перезаписываем.
    #>
    param(
        [Parameter(Mandatory)][string]$SourceDir,
        [Parameter(Mandatory)][string]$Destination
    )

    if (Test-Path -LiteralPath $Destination) {
        Remove-Item -LiteralPath $Destination -Force
    }

    [System.IO.Compression.ZipFile]::CreateFromDirectory(
        $SourceDir,
        $Destination,
        [System.IO.Compression.CompressionLevel]::Optimal,
        $false,
        [System.Text.Encoding]::UTF8
    )
}

function Build-Package {
    Write-Step 'Упаковка по требованиям приказа'

    Add-Type -AssemblyName System.IO.Compression.FileSystem

    $src     = $script:Cfg.CollectDir
    $pkgRoot = Join-Path $src '_package'
    if (Test-Path -LiteralPath $pkgRoot) { Remove-Item -LiteralPath $pkgRoot -Recurse -Force }
    New-Item -ItemType Directory -Force -Path $pkgRoot | Out-Null

    $made = 0
    foreach ($a in ($script:Arms | Where-Object { $_.Collected })) {
        $name = Get-SafeFileName (Expand-Name -Template $script:Cfg.ReportTemplate -Arm $a)
        $html = Join-Path $src ($a.ReportFile)

        $tmp = Join-Path $pkgRoot ('_tmp_' + $a.Arm)
        New-Item -ItemType Directory -Force -Path $tmp | Out-Null
        Copy-Item -LiteralPath $html -Destination (Join-Path $tmp $a.ReportFile) -Force

        $zip = Join-Path $pkgRoot ($name + '.zip')
        New-OvalZip -SourceDir $tmp -Destination $zip
        Remove-Item -LiteralPath $tmp -Recurse -Force
        $made++
        Write-Log ("{0}.zip" -f $name) 'OK'
    }

    # список АРМ внутрь архива
    if ($script:Cfg.ArmListPath -and (Test-Path -LiteralPath $script:Cfg.ArmListPath)) {
        Copy-Item -LiteralPath $script:Cfg.ArmListPath -Destination $pkgRoot -Force
    }

    $archName = $script:Cfg.ArchiveName.Replace('{org}', $script:Cfg.OrgName)
    $archName = $archName.Trim(' ', '.')
    if (-not $archName) { $archName = 'Отчеты ScanOVAL' }
    $finalDir = Join-Path $src 'Итог'
    New-Item -ItemType Directory -Force -Path $finalDir | Out-Null
    $final = Join-Path $finalDir ($archName + '.zip')

    New-OvalZip -SourceDir $pkgRoot -Destination $final

    Write-Log ("Упаковано {0} отчётов" -f $made) 'OK'
    Write-Log ("Итоговый архив: $final") 'OK'

    # если IP не определился (например, при -PackageOnly), берём из прошлой сводки
    $prevPath = Join-Path $finalDir 'Сводка.csv'
    if (Test-Path -LiteralPath $prevPath) {
        try {
            $prevIp = @{}
            Import-Csv -LiteralPath $prevPath -Encoding UTF8 | ForEach-Object {
                if ($_.Host -and $_.IP) { $prevIp[$_.Host] = $_.IP }
            }
            foreach ($a in $script:Arms) {
                if (-not $a.IP -and $prevIp.ContainsKey($a.Host)) { $a.IP = $prevIp[$a.Host] }
            }
        } catch { }
    }

    # сводка для отчёта
    $summary = Join-Path $finalDir 'Сводка.csv'
    $script:Arms | Select-Object Arm, Host, RealName, IP, IpList, Ispdn, Description, DeployStatus, ScanStatus, Collected, ReportFile |
        Export-Csv -LiteralPath $summary -NoTypeInformation -Encoding UTF8
    Write-Log ("Сводка: $summary") 'OK'

    Build-Mapping -OutDir $finalDir
    Build-Act -OutDir $finalDir
}

#endregion

#region ------------------------------------------------------------------ main

function Show-Summary {
    Write-Step 'Итог'

    $total    = $script:Arms.Count
    $scanned  = @($script:Arms | Where-Object { $_.Collected }).Count
    $offline  = @($script:Arms | Where-Object { -not $_.Online }).Count

    Write-Host ("  Всего АРМ      : {0}" -f $total)
    Write-Host ("  Отчёт получен  : {0}" -f $scanned) -ForegroundColor Green
    Write-Host ("  Недоступно     : {0}" -f $offline) -ForegroundColor $(if ($offline -gt 0) { 'Yellow' } else { 'Gray' })
    Write-Host ''

    if ($offline -gt 0) {
        Write-Host '  Требуют внимания:' -ForegroundColor Yellow
        foreach ($a in ($script:Arms | Where-Object { -not $_.Online -or -not $_.Collected })) {
            $why = 'нет связи'
            if ($a.Online -and -not $a.Collected) { $why = 'отчёт не сформирован' }
            Write-Host ("    АРМ №{0,-3} {1,-20} {2}" -f $a.Arm, $a.Host, $why) -ForegroundColor Yellow
        }
    }
}

# --- точка входа -----------------------------------------------------------

if (-not $SkipWizard) {
    Write-Host ''
    Write-Host '  ScanOVAL: массовый анализ защищённости АРМ' -ForegroundColor Cyan
    Write-Host '  Мастер настройки. Enter — принять значение по умолчанию.' -ForegroundColor DarkGray
}

Resolve-Configuration

if (-not $script:Arms) {
    if ($script:Cfg.ArmListPath -or $script:Cfg.UseAD) {
        Write-Step 'Список АРМ'
        $script:Arms = @(Import-ArmList -Path $script:Cfg.ArmListPath -Pattern $script:Cfg.NamePattern)
        foreach ($a in $script:Arms) {
            $a | Add-Member -NotePropertyName Online       -NotePropertyValue $false -Force
            $a | Add-Member -NotePropertyName DeployStatus -NotePropertyValue ''     -Force
            $a | Add-Member -NotePropertyName ScanStatus   -NotePropertyValue ''     -Force
            $a | Add-Member -NotePropertyName Collected    -NotePropertyValue $false -Force
            $a | Add-Member -NotePropertyName ReportFile   -NotePropertyValue ''     -Force
            $a | Add-Member -NotePropertyName IP           -NotePropertyValue ''     -Force
            $a | Add-Member -NotePropertyName RealName     -NotePropertyValue ''     -Force
            if (-not $a.PSObject.Properties['IpList']) {
                $a | Add-Member -NotePropertyName IpList   -NotePropertyValue ''     -Force
            }
        }
        Write-Log ("АРМ в списке: {0}" -f $script:Arms.Count) 'OK'
        Write-Log ("Первые: " + (($script:Arms | Select-Object -First 5 | ForEach-Object { "№$($_.Arm)/$($_.Host)" }) -join ', '))
    } else {
        throw 'Не задан список АРМ (-ArmListPath) и не включён -UseAD'
    }
}

if ($script:Arms.Count -eq 0) {
    throw 'Список АРМ пуст — проверь файл.'
}

# предупреждение о пустых именах
$noHost = @($script:Arms | Where-Object { -not $_.Host })
if ($noHost.Count -gt 0) {
    throw ("Не удалось определить имя ПК для {0} АРМ. Заполни колонку с именем компьютера или задай -NamePattern." -f $noHost.Count)
}

if ($PackageOnly) {
    # Отчёты берём из папки сбора, но не по шаблону имени, а по самой машине:
    # в имени отчёта есть только ИСПДн и номер АРМ, имени компьютера нет.
    # Если две записи списка дают одинаковое имя (пример: два АРМ на одном IP),
    # вторая осталась бы без отчёта. Поэтому ищем по двум признакам:
    # сначала точное имя по шаблону, затем любой HTML, где есть номер АРМ.
    $reportFiles = @(Get-ChildItem -LiteralPath $script:Cfg.CollectDir -Filter '*.html' -File -ErrorAction SilentlyContinue)
    $used = @{}

    foreach ($a in $script:Arms) {
        $rn = (Get-SafeFileName (Expand-Name -Template $script:Cfg.ReportTemplate -Arm $a)) + '.html'
        $found = $null

        if ((Test-Path -LiteralPath (Join-Path $script:Cfg.CollectDir $rn)) -and -not $used.ContainsKey($rn)) {
            $found = $rn
        }

        if (-not $found) {
            $alt = @($reportFiles |
                Where-Object { -not $used.ContainsKey($_.Name) -and $_.Name -match ('АРМ\s*№?\s*' + [regex]::Escape([string]$a.Arm) + '(?!\d)') } |
                Sort-Object LastWriteTime -Descending)
            if ($alt.Count -gt 0) {
                $found = $alt[0].Name
                Write-Log ("{0}: отчёт взят по номеру АРМ — {1}" -f $a.Host, $found) 'WARN'
            }
        }

        if ($found) { $used[$found] = $true }

        $a | Add-Member -NotePropertyName Collected    -NotePropertyValue ([bool]$found) -Force
        $a | Add-Member -NotePropertyName ReportFile   -NotePropertyValue $(if ($found) { $found } else { $rn }) -Force
        $a | Add-Member -NotePropertyName Online       -NotePropertyValue $true   -Force
        $a | Add-Member -NotePropertyName DeployStatus -NotePropertyValue 'skip'  -Force
        $a | Add-Member -NotePropertyName ScanStatus   -NotePropertyValue 'skip'  -Force
        $a | Add-Member -NotePropertyName IP           -NotePropertyValue ''      -Force
        $a | Add-Member -NotePropertyName RealName     -NotePropertyValue ''      -Force
        if (-not $a.PSObject.Properties['IpList']) {
            $a | Add-Member -NotePropertyName IpList   -NotePropertyValue ''      -Force
        }
    }

    # какие HTML в папке никому не достались — чтобы их не потерять
    $left = @($reportFiles | Where-Object { -not $used.ContainsKey($_.Name) })
    if ($left.Count -gt 0) {
        Write-Log ("В папке сбора есть отчёты, не привязанные к списку АРМ: {0}" -f $left.Count) 'WARN'
        foreach ($f in $left) { Write-Log ("  " + $f.Name) 'WARN' }
    }

    $collected = @($script:Arms | Where-Object { $_.Collected }).Count
    Write-Log ("Отчётов найдено: {0} из {1}" -f $collected, $script:Arms.Count) 'OK'

    Build-Package
    Show-Summary
    return
}

if (-not $CollectOnly) {
    Initialize-Stage
    Deploy-Fleet
    Invoke-FleetScan
}

if ($script:Cfg.DryRun) {
    Write-Step 'Пробный прогон'
    Write-Log 'Режим -DryRun: сбор отчётов и упаковка не выполняются.' 'WARN'
    Write-Log ("АРМ в списке: {0}" -f $script:Arms.Count) 'OK'
    foreach ($a in $script:Arms) {
        Write-Log ("  №{0,-3} {1,-20} {2}" -f $a.Arm, $a.Host, $a.Description)
    }
    Write-Host ''
    Write-Log 'Проверка параметров пройдена. Запусти без -DryRun.' 'OK'
    return
}

Collect-Results
Build-Package
Show-Summary

Write-Host ''

$total     = @($script:Arms).Count
$collected = @($script:Arms | Where-Object { $_.Collected }).Count

if ($total -gt 0 -and $collected -eq 0) {
    Write-Log ("Работа НЕ выполнена: ни одного отчёта из {0} АРМ не собрано." -f $total) 'ERR'
    Write-Log 'Смотри runner_<хост>.log и status_<хост>.txt в папке сбора — там причина по каждому АРМ.' 'WARN'
    exit 1
}

if ($collected -lt $total) {
    Write-Log ("Готово частично: собрано {0} из {1}. Остальные — в Сводка.csv." -f $collected, $total) 'WARN'
} else {
    Write-Log ("Готово. Отчёты и архив: " + (Join-Path $script:Cfg.CollectDir 'Итог')) 'OK'
}

#endregion
