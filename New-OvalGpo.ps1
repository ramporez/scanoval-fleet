#Requires -Version 4.0
<#
.SYNOPSIS
    Готовит файлы для раскатки ScanOVAL через групповые политики.

.DESCRIPTION
    Генерирует набор файлов, которые остаётся только положить в SYSVOL и
    привязать к GPO. Политика не трогается — домен не меняется.

    Что получится в OutputDir:
      ScanOVAL\Deploy-ScanOVAL.ps1   — startup-скрипт (SYSTEM): копирует дистрибутив,
                                       ставит MSI, регистрирует задачу сканирования
      ScanOVAL\Run-ScanOVAL.cmd      — обёртка запуска агента (используется задачей)
      ScanOVAL\job.json              — шаблон задания, подставляется на месте
      ScanOVAL\Startup.cmd           — то, что указывается в GPO как startup script
      ScanOVAL\README.md             — пошаговая инструкция для GPMC

    Логика: startup-скрипт (SYSTEM) раскладывает файлы и создаёт задачу
    «ScanOVAL-Fleet» с триггером «при входе в систему», которая запускает
    агента в сессии пользователя с правами администратора. Только так
    GUI ScanOVAL становится видимым и управляемым.

.PARAMETER PayloadPath
    Папка с scanoval.msi, AllForFSTEC*.xml и OvalRunner.ps1.

.PARAMETER OutputDir
    Куда сложить готовый комплект.

.PARAMETER ReportTemplate
    Шаблон имени отчёта, по умолчанию «АРМ №{0}».

.EXAMPLE
    .\New-OvalGpo.ps1 -PayloadPath \\srv\Distr\ScanOVAL -OutputDir .\gpo
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PayloadPath,
    [Parameter(Mandatory)][string]$OutputDir,
    [string]$ReportTemplate = 'АРМ №{0}',
    [string]$RemoteWorkDir  = 'C:\ScanOVAL',
    [int]$TimeoutMin        = 90
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $PayloadPath)) {
    throw "Папка с дистрибутивом не найдена: $PayloadPath"
}
if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
}

$files = @(Get-ChildItem -LiteralPath $PayloadPath -File |
           Where-Object { $_.Extension -in @('.msi','.xml','.ps1') })
if ($files.Count -eq 0) {
    throw "В $PayloadPath нет файлов .msi/.xml/.ps1"
}

Write-Host ("Файлов для раскатки: {0}" -f $files.Count) -ForegroundColor Cyan

$utf8 = New-Object System.Text.UTF8Encoding($true)

# --- startup-скрипт (SYSTEM)
$deploy = @'
#Requires -Version 4.0
# Startup-скрипт GPO. Выполняется от SYSTEM при загрузке АРМ.
# Раскладывает дистрибутив, ставит ScanOVAL, регистрирует задачу сканирования.

$ErrorActionPreference = 'Continue'

$PayloadSource = '__PAYLOAD_SOURCE__'
$WorkDir       = '__WORK_DIR__'
$TimeoutMin    = __TIMEOUT_MIN__
$ReportTemplate= '__REPORT_TEMPLATE__'

$log = Join-Path $env:SystemDrive 'ScanOVAL\deploy.log'
New-Item -ItemType Directory -Force -Path (Join-Path $env:SystemDrive 'ScanOVAL') | Out-Null

function Log([string]$m) {
    $line = '[{0}] {1}' -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $m
    Add-Content -LiteralPath $log -Value $line -Encoding UTF8
}

Log "Старт раскатки. Источник: $PayloadSource"

# 1. файлы
try {
    if (-not (Test-Path -LiteralPath $WorkDir)) {
        New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    }
    $items = Get-ChildItem -LiteralPath $PayloadSource -File
    foreach ($i in $items) {
        $dst = Join-Path $WorkDir $i.Name
        if ((Test-Path -LiteralPath $dst) -and ((Get-Item $dst).Length -eq $i.Length)) { continue }
        Copy-Item -LiteralPath $i.FullName -Destination $dst -Force
        Log "скопирован $($i.Name)"
    }
} catch {
    Log "ОШИБКА копирования: $($_.Exception.Message)"
}

# 2. установка
$msi = Get-ChildItem -LiteralPath $WorkDir -Filter '*.msi' -File | Select-Object -First 1
$installed = Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'ScanOVAL\ScanOVAL.exe')
if ($msi -and -not $installed) {
    Log 'Установка ScanOVAL...'
    $p = Start-Process msiexec.exe -ArgumentList "/i `"$($msi.FullName)`" /qn /norestart /l*v `"$WorkDir\install.log`"" -Wait -PassThru
    Log "msiexec код $($p.ExitCode)"
} else {
    Log 'ScanOVAL уже установлен или MSI не найден'
}

# 3. задание для пользовательской сессии
$taskName = 'ScanOVAL-Fleet'
try {
    $runner = Join-Path $WorkDir 'OvalRunner.ps1'
    $job    = Join-Path $WorkDir 'job.json'

    # номер АРМ: из arms.csv (если положили рядом), иначе из имени компьютера
    $armNumber = 0
    $mapFile = Join-Path $WorkDir 'arms.csv'
    if (Test-Path -LiteralPath $mapFile) {
        $row = Import-Csv -LiteralPath $mapFile -Delimiter ';' -Encoding UTF8 |
               Where-Object { $_.Host -eq $env:COMPUTERNAME } | Select-Object -First 1
        if ($row -and $row.Arm) { $armNumber = [int]$row.Arm }
    }
    if ($armNumber -eq 0 -and $env:COMPUTERNAME -match '(\d+)\s*$') {
        $armNumber = [int]$Matches[1]
    }

    $armLabel = $ReportTemplate -replace '\{0\}', $armNumber
    $defs = @(Get-ChildItem -LiteralPath $WorkDir -Filter 'AllForFSTEC*.xml' -File |
              ForEach-Object { $_.FullName })

    $jobObj = [pscustomobject]@{
        Arm         = $armLabel
        ArmNumber   = $armNumber
        Computer    = $env:COMPUTERNAME
        OutDir      = (Join-Path $WorkDir 'out')
        Definitions = $defs
        TimeoutMin  = $TimeoutMin
        DumpUi      = $false
        ReportFile  = ($armLabel + '.html')
    }
    $jobJson = $jobObj | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($job, $jobJson, (New-Object System.Text.UTF8Encoding($false)))
    Log "job.json создан: $armLabel"

    $arg    = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$runner`" -Job `"$job`""

    $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arg
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $princ   = New-ScheduledTaskPrincipal -GroupId 'BUILTIN\Users' -RunLevel Highest
    $sett    = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
                -ExecutionTimeLimit (New-TimeSpan -Minutes ($TimeoutMin + 30)) -MultipleInstances IgnoreNew

    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
        -Principal $princ -Settings $sett -Force | Out-Null
    Log "задача $taskName зарегистрирована"
} catch {
    Log "ОШИБКА регистрации задачи: $($_.Exception.Message)"
}

Log 'Раскатка завершена'
'@

$deploy = $deploy.Replace('__PAYLOAD_SOURCE__', $PayloadPath)
$deploy = $deploy.Replace('__WORK_DIR__',      $RemoteWorkDir)
$deploy = $deploy.Replace('__TIMEOUT_MIN__',   $TimeoutMin.ToString())
$deploy = $deploy.Replace('__REPORT_TEMPLATE__', $ReportTemplate)

$deployPath = Join-Path $OutputDir 'Deploy-ScanOVAL.ps1'
[System.IO.File]::WriteAllText($deployPath, $deploy, $utf8)
Write-Host "  Deploy-ScanOVAL.ps1" -ForegroundColor Green

# --- startup.cmd
$startup = @'
@echo off
rem Startup-скрипт GPO: запускает PowerShell-раскатку от SYSTEM.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Deploy-ScanOVAL.ps1"
exit /b 0
'@
$startupPath = Join-Path $OutputDir 'Startup.cmd'
[System.IO.File]::WriteAllText($startupPath, $startup, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "  Startup.cmd" -ForegroundColor Green

# --- шаблон job.json
$jobObj = [pscustomobject]@{
    Arm         = ($ReportTemplate -replace '\{0\}', '0')
    ArmNumber   = 0
    Computer    = $env:COMPUTERNAME
    OutDir      = (Join-Path $RemoteWorkDir 'out')
    Definitions = @($files | Where-Object { $_.Extension -eq '.xml' } | ForEach-Object { Join-Path $RemoteWorkDir $_.Name })
    TimeoutMin  = $TimeoutMin
    DumpUi      = $false
    ReportFile  = 'report.html'
}
$jobPath = Join-Path $OutputDir 'job.template.json'
[System.IO.File]::WriteAllText($jobPath, ($jobObj | ConvertTo-Json -Depth 5), $utf8)
Write-Host "  job.template.json" -ForegroundColor Green

# --- инструкция
$readme = @"
# Раскатка ScanOVAL через GPO

Комплект подготовлен: $(Get-Date -Format 'yyyy-MM-dd HH:mm').
Источник дистрибутива: `$PayloadPath = $PayloadPath`

## Что лежит в этой папке

| Файл | Назначение |
|---|---|
| ``Startup.cmd`` | указывается в GPO как startup-скрипт |
| ``Deploy-ScanOVAL.ps1`` | копирует дистрибутив, ставит MSI, создаёт задачу |
| ``job.template.json`` | шаблон задания для агента |

## Порядок

1. Создать в SYSVOL папку с дистрибутивом, например
   ``\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\scripts\ScanOVAL``
   и положить туда **все** файлы из ``$PayloadPath``:
   - ``scanoval.msi``
   - ``AllForFSTEC_*.xml`` (оба)
   - ``OvalRunner.ps1``

2. Туда же положить ``Startup.cmd`` и ``Deploy-ScanOVAL.ps1`` из этой папки.

3. В GPMC создать политику, привязать к OU с АРМ:
   *Конфигурация компьютера → Политики → Конфигурация Windows →
   Сценарии (загрузка/завершение) → Загрузка* → добавить ``Startup.cmd``.

4. Проверить, что у ``Domain Computers`` есть **чтение** на папку в SYSVOL.
   Startup-скрипт работает от имени компьютера, а не пользователя.

5. Перезагрузить один АРМ и посмотреть ``C:\ScanOVAL\deploy.log``.

## Как это работает

Startup-скрипт выполняется от SYSTEM: он не видит рабочий стол, поэтому
сам ScanOVAL не запускает. Вместо этого он регистрирует задачу
``ScanOVAL-Fleet`` с триггером «при входе в систему» и правами
администратора. Задача стартует агента в сессии пользователя — только там
окно ScanOVAL существует и его можно автоматизировать.

## Ограничения

- Если на АРМ никто не входит в систему, сканирование не запустится.
  Такие машины придётся обработать отдельно (RDP + ручной запуск).
- Пароли в политике не хранятся: задача идёт от группы ``BUILTIN\Users``
  с ``RunLevel Highest``. Если пользователь не локальный администратор,
  повышение не сработает — тогда задачу нужно вешать от отдельной учётной
  записи через GPP (Immediate Task) с сохранённым паролем.
- Первый прогон на одном АРМ делать вручную с ``-Calibrate`` у агента:
  ``powershell -ExecutionPolicy Bypass -File C:\ScanOVAL\OvalRunner.ps1 -Calibrate``
  и посмотреть ``%TEMP%\scanoval-calibrate.log`` — там дерево UI Automation.
"@
$readmePath = Join-Path $OutputDir 'README.md'
[System.IO.File]::WriteAllText($readmePath, $readme, $utf8)
Write-Host "  README.md" -ForegroundColor Green

Write-Host ''
Write-Host ("Комплект для GPO готов: {0}" -f $OutputDir) -ForegroundColor Cyan
Write-Host 'Дальше — по шагам из README.md.' -ForegroundColor Gray
