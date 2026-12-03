#Requires -Version 4.0
<#
.SYNOPSIS
    Агент сканирования ScanOVAL. Запускается на каждом АРМ.

.DESCRIPTION
    ScanOVAL не имеет командной строки, поэтому агент:
      1. запускает ScanOVAL.exe;
      2. находит окно и управляет им через UI Automation;
      3. загружает список уязвимостей, запускает проверку;
      4. сохраняет HTML-отчёт в OutDir;
      5. пишет статус в status.txt и подробный лог в runner.log.

    Все шаги пишут снимок дерева UI Automation в лог — по нему легко
    поправить шаблоны, если версия ScanOVAL отличается.

.PARAMETER Job
    Путь к job.json, подготовленному Start-OvalFleet.ps1.

.PARAMETER Calibrate
    Только запустить ScanOVAL, снять дерево UI и выйти. Для первого прогона.

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File OvalRunner.ps1 -Job C:\ScanOVAL\job.json

.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File OvalRunner.ps1 -Calibrate
#>
[CmdletBinding()]
param(
    [string]$Job,
    [switch]$Calibrate,
    [string]$ExePath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Off

#region ---------------------------------------------------------------- журнал

$script:LogPath   = $null
$script:OutDir    = $null
$script:StatusPath = $null

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '[{0}][{1,-4}] {2}' -f (Get-Date).ToString('HH:mm:ss'), $Level, $Message
    Write-Host $line
    if ($script:LogPath) {
        try { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 } catch { }
    }
}

function Set-Status {
    param([string]$Value)
    if ($script:StatusPath) {
        try { Set-Content -LiteralPath $script:StatusPath -Value $Value -Encoding UTF8 } catch { }
    }
}

#endregion

#region ------------------------------------------------------- UI Automation

Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

# запасной способ нажатия — клик мышью по координатам кнопки
if (-not ('W32Mouse.Native' -as [type])) {
    Add-Type -Namespace W32Mouse -Name Native -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetCursorPos(int X, int Y);
[DllImport("user32.dll")] public static extern void mouse_event(uint dwFlags, uint dx, uint dy, uint dwData, int dwExtraInfo);
'@
}

# Работа с диалогом выбора файла напрямую через сообщения Windows.
# UI Automation на этом диалоге ненадёжен: у поля и кнопки ControlType = Pane,
# и паттерны на них не срабатывают. Сообщения же работают всегда.
if (-not ('W32Dlg.Helper' -as [type])) {
    Add-Type -Namespace W32Dlg -Name Helper -MemberDefinition @'
[DllImport("user32.dll", CharSet=CharSet.Unicode)]
public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam);

[DllImport("user32.dll")]
public static extern IntPtr SendMessage(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

[DllImport("user32.dll")]
public static extern IntPtr GetDlgItem(IntPtr hDlg, int nIDDlgItem);

[DllImport("user32.dll", CharSet=CharSet.Unicode)]
public static extern IntPtr FindWindowEx(IntPtr hWndParent, IntPtr hWndChildAfter, string lpszClass, string lpszWindow);

// Поле «Имя файла»: ComboBoxEx32 (1148) -> ComboBox -> Edit
public static bool SetFileName(IntPtr hDlg, string path) {
    IntPtr hEdit = IntPtr.Zero;
    IntPtr hComboEx = GetDlgItem(hDlg, 1148);
    if (hComboEx != IntPtr.Zero) {
        IntPtr hCombo = FindWindowEx(hComboEx, IntPtr.Zero, "ComboBox", null);
        if (hCombo != IntPtr.Zero) hEdit = FindWindowEx(hCombo, IntPtr.Zero, "Edit", null);
        if (hEdit == IntPtr.Zero) hEdit = FindWindowEx(hComboEx, IntPtr.Zero, "Edit", null);
    }
    if (hEdit == IntPtr.Zero) return false;
    SendMessage(hEdit, 0x000C, IntPtr.Zero, path);   // WM_SETTEXT
    return true;
}

// Кнопка «Открыть» — стандартный IDOK
public static bool ClickOk(IntPtr hDlg) {
    IntPtr hOk = GetDlgItem(hDlg, 1);
    if (hOk == IntPtr.Zero) return false;
    SendMessage(hOk, 0x00F5, IntPtr.Zero, IntPtr.Zero);   // BM_CLICK
    return true;
}

// Записать текст в произвольное поле по его дескриптору.
// Диалог сохранения устроен иначе, чем диалог открытия: поле имеет id=1001
// внутри FileNameControlHost, поэтому GetDlgItem(hDlg, 1148) там не работает.
public static bool SetText(IntPtr hWnd, string text) {
    if (hWnd == IntPtr.Zero) return false;
    SendMessage(hWnd, 0x000C, IntPtr.Zero, text);   // WM_SETTEXT
    return true;
}

// Нажать произвольную кнопку по её дескриптору
public static bool ClickButton(IntPtr hWnd) {
    if (hWnd == IntPtr.Zero) return false;
    SendMessage(hWnd, 0x00F5, IntPtr.Zero, IntPtr.Zero);   // BM_CLICK
    return true;
}

[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
[DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, IntPtr lpdwProcessId);
[DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
[DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
[DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);

// Вывести окно на передний план вопреки блокировке Windows.
// SetForegroundWindow сам по себе не срабатывает, если вызывающий процесс
// не является активным приложением: система это запрещает.
// Обход — временно присоединиться к потоку активного окна (AttachThreadInput),
// тогда вызов считается «своим».
public static bool ForceForeground(IntPtr hWnd) {
    if (hWnd == IntPtr.Zero) return false;

    ShowWindow(hWnd, 9);   // SW_RESTORE

    IntPtr hFg = GetForegroundWindow();
    uint tidFg = 0;
    if (hFg != IntPtr.Zero) { tidFg = GetWindowThreadProcessId(hFg, IntPtr.Zero); }
    uint tidCur = GetCurrentThreadId();

    bool attached = false;
    if (tidFg != 0 && tidFg != tidCur) {
        attached = AttachThreadInput(tidCur, tidFg, true);
    }

    BringWindowToTop(hWnd);
    SetForegroundWindow(hWnd);

    if (attached) { AttachThreadInput(tidCur, tidFg, false); }

    return (GetForegroundWindow() == hWnd);
}
'@
}

$AE = [System.Windows.Automation.AutomationElement]
$TS = [System.Windows.Automation.TreeScope]
$CT = [System.Windows.Automation.ControlType]

function Get-Tree {
    param(
        [System.Windows.Automation.AutomationElement]$Root,
        [int]$MaxDepth = 6
    )
    $result = New-Object System.Collections.ArrayList

    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker

    function Walk([System.Windows.Automation.AutomationElement]$el, [int]$depth) {
        if ($depth -gt $MaxDepth) { return }
        $name = ''
        $ct   = ''
        $aid  = ''
        $cls  = ''
        $en   = $false
        try { $name = $el.Current.Name } catch { }
        try { $ct   = $el.Current.ControlType.ProgrammaticName } catch { }
        try { $aid  = $el.Current.AutomationId } catch { }
        try { $cls  = $el.Current.ClassName } catch { }
        try { $en   = $el.Current.IsEnabled } catch { }

        [void]$result.Add([pscustomobject]@{
            Depth = $depth
            Name  = $name
            Type  = ($ct -replace 'ControlType\.', '')
            AutoId= $aid
            Class = $cls
            Enabled = $en
            Element = $el
        })

        $child = $walker.GetFirstChild($el)
        while ($child) {
            Walk $child ($depth + 1)
            try { $child = $walker.GetNextSibling($child) } catch { break }
        }
    }

    Walk $Root 0
    return $result
}

function Write-Tree {
    param([string]$Caption, [System.Windows.Automation.AutomationElement]$Root)
    Write-Log "--- дерево UI: $Caption ---"
    try {
        $nodes = Get-Tree -Root $Root -MaxDepth 7
        foreach ($n in $nodes) {
            $pad = '  ' * $n.Depth
            $line = '{0}[{1}] "{2}" id={3} cls={4} enabled={5}' -f $pad, $n.Type, $n.Name, $n.AutoId, $n.Class, $n.Enabled
            if ($script:LogPath) { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 }
        }
        Write-Log ("  элементов: {0}" -f $nodes.Count)
    } catch {
        Write-Log ("  не удалось снять дерево: {0}" -f $_.Exception.Message) 'WARN'
    }
}

function Find-Element {
    param(
        [System.Windows.Automation.AutomationElement]$Root,
        [string]$NamePattern,
        [string]$TypeName,
        [switch]$EnabledOnly,
        [int]$TimeoutSec = 20
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    do {
        try {
            $nodes = Get-Tree -Root $Root -MaxDepth 8
            foreach ($n in $nodes) {
                if ($TypeName -and $n.Type -ne $TypeName) { continue }
                if ($EnabledOnly -and -not $n.Enabled) { continue }
                if ($NamePattern -and ($n.Name -notmatch $NamePattern)) { continue }
                return $n.Element
            }
        } catch { }

        Start-Sleep -Milliseconds 700
    } while ((Get-Date) -lt $deadline)

    return $null
}

function Find-ControlButton {
    <#
        У кнопок ScanOVAL нет текстовых подписей — только иконки, поэтому
        искать по имени бесполезно. Зато у контейнеров есть стабильный
        ClassName: FileOpenControl, StartStopControl, OpenSaveReportControl.
        Берём контейнер по классу и внутри него — кнопку по индексу.
    #>
    param(
        [System.Windows.Automation.AutomationElement]$Root,
        [Parameter(Mandatory)][string]$ControlClass,
        [int]$Index = 0,
        [ValidateSet('Any','Enabled','Disabled')][string]$State = 'Any',
        [int]$TimeoutSec = 20
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)

    do {
        try {
            $cond = New-Object System.Windows.Automation.PropertyCondition($AE::ClassNameProperty, $ControlClass)
            $ctl = $Root.FindFirst($TS::Descendants, $cond)

            if ($ctl) {
                $btnCond = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button)
                $btns = $ctl.FindAll($TS::Descendants, $btnCond)

                if ($btns.Count -gt $Index) {
                    $b = $btns.Item($Index)
                    $en = $false
                    try { $en = $b.Current.IsEnabled } catch { }

                    $okState = $false
                    if ($State -eq 'Any') { $okState = $true }
                    elseif ($State -eq 'Enabled' -and $en) { $okState = $true }
                    elseif ($State -eq 'Disabled' -and -not $en) { $okState = $true }

                    if ($okState) { return $b }
                }
            }
        } catch { }

        Start-Sleep -Milliseconds 800
    } while ((Get-Date) -lt $deadline)

    return $null
}

function Invoke-Element {
    <#
        Нажимает элемент. WPF-кнопки ScanOVAL ведут себя по-разному:
        часть поддерживает InvokePattern, часть — нет. Пробуем по очереди,
        последний вариант — клик мышью по координатам.
    #>
    param(
        [System.Windows.Automation.AutomationElement]$Element,
        [switch]$ForceMouse
    )

    if (-not $Element) { return $false }

    if (-not $ForceMouse) {
        # 1) InvokePattern
        try {
            $p = $Element.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
            $p.Invoke()
            Write-Log '    нажато (InvokePattern)'
            return $true
        } catch { }

        # 2) SelectionItemPattern
        try {
            $p = $Element.GetCurrentPattern([System.Windows.Automation.SelectionItemPattern]::Pattern)
            $p.Select()
            Write-Log '    нажато (SelectionItemPattern)'
            return $true
        } catch { }
    }

    # 3) клик мышью по центру кнопки
    try {
        $pt = $Element.GetClickablePoint()
        [void][W32Mouse.Native]::SetCursorPos([int]$pt.X, [int]$pt.Y)
        Start-Sleep -Milliseconds 250
        [W32Mouse.Native]::mouse_event(0x0002, 0, 0, 0, 0)
        Start-Sleep -Milliseconds 60
        [W32Mouse.Native]::mouse_event(0x0004, 0, 0, 0, 0)
        Write-Log ("    нажато (клик мышью в {0},{1})" -f [int]$pt.X, [int]$pt.Y)
        return $true
    } catch { }

    # SendKeys здесь не годится: у процесса от SYSTEM нет активного рабочего
    # стола ввода, и SendWait падает с «Отказано в доступе».
    Write-Log '    нажать не удалось: нет InvokePattern и не вышло кликнуть' 'ERR'
    return $false
}

function Wait-Window {
    <#
        Ждёт окно ScanOVAL. Сначала ищет по PID процесса, затем — любое окно,
        в чьём заголовке или классе есть ScanOVAL: приложение может стартовать
        через промежуточный процесс, и тогда PID не совпадает.
        Если процесс завершился — не ждём впустую.
    #>
    param([int]$ProcessId, [int]$TimeoutSec = 120)

    $cond = New-Object System.Windows.Automation.PropertyCondition($AE::ProcessIdProperty, $ProcessId)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $tick = 0

    while ((Get-Date) -lt $deadline) {
        try {
            $win = $AE::RootElement.FindFirst($TS::Children, $cond)
            if ($win) { return $win }
        } catch { }

        # запасной поиск по заголовку — раз в пару секунд, чтобы не тормозить
        $tick++
        if ($tick % 4 -eq 0) {
            try {
                $all = $AE::RootElement.FindAll($TS::Children, [System.Windows.Automation.Condition]::TrueCondition)
                foreach ($w in $all) {
                    try {
                        $nm = $w.Current.Name
                        $cl = $w.Current.ClassName
                        if ($nm -match 'ScanOVAL' -or $cl -match 'ScanOVAL') {
                            Write-Log ("  окно найдено по заголовку: PID={0} имя='{1}'" -f $w.Current.ProcessId, $nm)
                            return $w
                        }
                    } catch { }
                }
            } catch { }
        }

        if (-not (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
            Write-Log '  процесс ScanOVAL завершился, ждать нечего' 'WARN'
            return $null
        }

        Start-Sleep -Milliseconds 700
    }
    return $null
}

function Close-ModalDialogs {
    param([System.Windows.Automation.AutomationElement]$Root)

    $patterns = '^(ОК|Ok|OK|Да|Принять|Согласен|Продолжить|Закрыть|Close)$'
    for ($i = 0; $i -lt 3; $i++) {
        $btn = Find-Element -Root $Root -NamePattern $patterns -TypeName 'Button' -EnabledOnly -TimeoutSec 3
        if (-not $btn) { break }
        Write-Log '  закрываю модальное окно'
        [void](Invoke-Element -Element $btn)
        Start-Sleep -Seconds 1
    }
}

function Set-FileDialogPath {
    <#
        Вводит путь в диалог выбора файла и подтверждает выбор.
        Диалоги открытия и сохранения устроены по-разному:
          открытие:  ComboBoxEx32 -> ComboBox -> Edit, id=1148
          сохранение: FileNameControlHost -> Edit,        id=1001
        Поэтому поле ищется по трём вариантам, а путь пишется прямо
        в дескриптор поля сообщением WM_SETTEXT. UI Automation — запасной путь.
    #>
    param(
        [System.Windows.Automation.AutomationElement]$DialogRoot,
        [string]$Path
    )

    $hDlg = [IntPtr]::Zero
    try { $hDlg = [IntPtr]$DialogRoot.Current.NativeWindowHandle } catch { }

    # --- 1. найти поле ввода
    $editEl = $null
    $how = ''

    foreach ($probe in @('1148', '1001', '')) {
        try {
            $cCls = New-Object System.Windows.Automation.PropertyCondition($AE::ClassNameProperty, 'Edit')
            if ($probe) {
                $cId  = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, $probe)
                $cond = New-Object System.Windows.Automation.AndCondition($cId, $cCls)
            } else {
                $cond = $cCls
            }

            $el = $DialogRoot.FindFirst($TS::Descendants, $cond)
            if ($el) {
                $editEl = $el
                if ($probe) { $how = "id=$probe" } else { $how = 'любое поле Edit' }
                break
            }
        } catch { }
    }

    if (-not $editEl) {
        Write-Log '  поле имени файла не найдено' 'ERR'
        Write-Tree -Caption 'диалог без поля имени файла' -Root $DialogRoot
        return $false
    }

    # --- 2. записать путь
    $set = $false

    try {
        $h = [IntPtr]$editEl.Current.NativeWindowHandle
        if ($h -ne [IntPtr]::Zero) { $set = [W32Dlg.Helper]::SetText($h, $Path) }
    } catch { }

    if (-not $set) {
        try {
            $vp = $editEl.GetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern)
            $vp.SetValue($Path)
            $set = $true
        } catch { }
    }

    if (-not $set) {
        Write-Log '  не удалось записать путь в поле' 'ERR'
        Write-Tree -Caption 'поле не принимает значение' -Root $DialogRoot
        return $false
    }
    Write-Log ("  путь введён ({0}): {1}" -f $how, $Path)

    Start-Sleep -Milliseconds 600

    # --- 3. нажать кнопку подтверждения
    $clicked = $false

    if ($hDlg -ne [IntPtr]::Zero) {
        try { $clicked = [W32Dlg.Helper]::ClickOk($hDlg) } catch { }
        if ($clicked) { Write-Log '  нажато подтверждение (BM_CLICK, IDOK)' }
    }

    if (-not $clicked) {
        $ok = $null
        try {
            $cId1 = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, '1')
            $cBtn = New-Object System.Windows.Automation.PropertyCondition($AE::ClassNameProperty, 'Button')
            $ok = $DialogRoot.FindFirst($TS::Descendants, (New-Object System.Windows.Automation.AndCondition($cId1, $cBtn)))
        } catch { }

        if (-not $ok) {
            try {
                $nodes = Get-Tree -Root $DialogRoot -MaxDepth 10
                $n = $nodes | Where-Object { $_.Type -eq 'Button' -and $_.Name -match '(?i)^(сохран|открыт|экспорт)' } | Select-Object -First 1
                if ($n) { $ok = $n.Element }
            } catch { }
        }

        if (-not $ok) {
            Write-Log '  кнопка подтверждения не найдена' 'ERR'
            Write-Tree -Caption 'диалог без кнопки подтверждения' -Root $DialogRoot
            return $false
        }
        [void](Invoke-Element -Element $ok)
    }

    Start-Sleep -Milliseconds 700
    return $true
}

function Write-TopWindows {
    <#
        Список всех окон верхнего уровня. Нужен, когда ожидаемый диалог
        не нашёлся: сразу видно, что на самом деле открылось.
    #>
    param([string]$Caption)

    Write-Log ("--- окна верхнего уровня: $Caption ---")
    $count = 0
    try {
        $all = $AE::RootElement.FindAll($TS::Children, [System.Windows.Automation.Condition]::TrueCondition)
        $count = $all.Count
        foreach ($w in $all) {
            try {
                $line = '  [{0}] "{1}" PID={2} cls={3}' -f $w.Current.ControlType.ProgrammaticName, $w.Current.Name, $w.Current.ProcessId, $w.Current.ClassName
                if ($script:LogPath) { Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 }
            } catch { }
        }
    } catch {
        Write-Log ("  не удалось перечислить окна: {0}" -f $_.Exception.Message) 'WARN'
    }
    Write-Log ("  всего окон: {0}" -f $count)
}

function Get-FileDialog {
    <#
        Ждёт диалог выбора файла.
        Ищем и на верхнем уровне рабочего стола, и вложенно: диалог может быть
        дочерним окном ScanOVAL, а не самостоятельным окном.
        Плюс запасной поиск по заголовку — на случай своего диалога приложения.
    #>
    param([int]$TimeoutSec = 20)

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $cond = New-Object System.Windows.Automation.PropertyCondition($AE::ClassNameProperty, '#32770')

            $dlg = $AE::RootElement.FindFirst($TS::Children, $cond)
            if ($dlg) { return $dlg }

            $dlg = $AE::RootElement.FindFirst($TS::Descendants, $cond)
            if ($dlg) { return $dlg }
        } catch { }

        try {
            $all = $AE::RootElement.FindAll($TS::Children, [System.Windows.Automation.Condition]::TrueCondition)
            foreach ($w in $all) {
                try {
                    $nm = $w.Current.Name
                    if ($nm -match '(?i)^(открыт|сохран|выбор файла|open|save|выберите файл)') { return $w }
                } catch { }
            }
        } catch { }

        Start-Sleep -Milliseconds 500
    }
    return $null
}

function Get-TopWindowList {
    <#
        Все окна верхнего уровня с дескрипторами. Нужно, чтобы поймать новое
        окно по факту появления, а не угадывать его заголовок или класс.
    #>
    $res = @()
    try {
        $all = $AE::RootElement.FindAll($TS::Children, [System.Windows.Automation.Condition]::TrueCondition)
        foreach ($w in $all) {
            try {
                $h = [IntPtr]$w.Current.NativeWindowHandle
                if ($h -eq [IntPtr]::Zero) { continue }
                $res += [pscustomobject]@{
                    Handle  = $h
                    Name    = $w.Current.Name
                    Class   = $w.Current.ClassName
                    Pid     = $w.Current.ProcessId
                    Element = $w
                }
            } catch { }
        }
    } catch { }
    return $res
}

function Wait-NewWindow {
    <#
        Ждёт появления окна, которого не было в списке $Before.
        Работает независимо от того, стандартный это диалог или своё окно
        приложения: важно только, что оно новое.
    #>
    param([object[]]$Before, [int]$TimeoutSec = 30)

    $known = @($Before | ForEach-Object { $_.Handle })
    $deadline = (Get-Date).AddSeconds($TimeoutSec)

    while ((Get-Date) -lt $deadline) {
        foreach ($w in (Get-TopWindowList)) {
            if ($known -notcontains $w.Handle) {
                Write-Log ("  новое окно: '{0}' cls={1} PID={2}" -f $w.Name, $w.Class, $w.Pid)
                return $w.Element
            }
        }
        Start-Sleep -Milliseconds 700
    }
    return $null
}

function Wait-ChildDialog {
    <#
        Ждёт диалог #32770 среди потомков указанного окна.
        ScanOVAL открывает диалог сохранения как ДОЧЕРНЕЕ окно главного,
        а не как самостоятельное окно рабочего стола. Поэтому поиск только
        по верхнему уровню его не находит — на этом и застряли.
    #>
    param(
        [System.Windows.Automation.AutomationElement]$Root,
        [int]$TimeoutSec = 30
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        try {
            $cond = New-Object System.Windows.Automation.PropertyCondition($AE::ClassNameProperty, '#32770')
            $dlg = $Root.FindFirst($TS::Descendants, $cond)
            if ($dlg) { return $dlg }
        } catch { }
        Start-Sleep -Milliseconds 700
    }
    return $null
}

function Close-InfoDialog {
    <#
        Закрывает служебное окно ScanOVAL с единственной кнопкой подтверждения
        (например «Отчёт сохранён»). Без этого приложение остаётся модальным
        и дальнейшие действия не проходят.
        Кнопку ищем ТОЛЬКО по подписи OK/ОК: у диалога сохранения тоже есть
        кнопка с идентификатором 1, и по нему можно нажать «Сохранить» повторно.
    #>
    param(
        [System.Windows.Automation.AutomationElement]$Root,
        [int]$TimeoutSec = 8
    )

    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $dlg = $null
        try {
            $cond = New-Object System.Windows.Automation.PropertyCondition($AE::ClassNameProperty, '#32770')
            $dlg = $Root.FindFirst($TS::Descendants, $cond)
        } catch { }

        if ($dlg) {
            $ok = $null
            try {
                $nodes = Get-Tree -Root $dlg -MaxDepth 5
                $n = $nodes | Where-Object { $_.Type -eq 'Button' -and $_.Name -match '(?i)^\s*(ok|ок)\s*$' } | Select-Object -First 1
                if ($n) { $ok = $n.Element }
            } catch { }

            if ($ok) {
                [void](Invoke-Element -Element $ok)
                Write-Log '  служебное окно ScanOVAL закрыто'
                Start-Sleep -Milliseconds 800
                return $true
            }
            return $false
        }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Activate-Window {
    <#
        Выводит окно на передний план. Без этого нажатия на кнопки ScanOVAL
        проходят вхолостую: приложение не считает себя активным и не открывает
        дочерние окна (в том числе диалог сохранения отчёта).
        SetForegroundWindow сам по себе блокируется Windows, поэтому идём
        через AttachThreadInput.
    #>
    param([System.Windows.Automation.AutomationElement]$Window)

    try {
        $h = [IntPtr]$Window.Current.NativeWindowHandle
        if ($h -eq [IntPtr]::Zero) { return $false }

        $ok = [W32Dlg.Helper]::ForceForeground($h)
        Start-Sleep -Milliseconds 600

        if ($ok) {
            Write-Log '  окно ScanOVAL выведено на передний план'
        } else {
            Write-Log '  вывести окно на передний план не удалось' 'WARN'
        }
        return $ok
    } catch {
        Write-Log ("  ошибка активации окна: {0}" -f $_.Exception.Message) 'WARN'
        return $false
    }
}

function Dismiss-AccessPrompt {
    <#
        Windows иногда показывает «Доступ к папке запрещён» с кнопкой
        «Продолжить» — например, когда папка создана другим пользователем.
        Такое окно перекрывает диалог выбора файла.
        Ищем напрямую по условию: обход всего дерева был бы слишком медленным.
    #>
    for ($i = 0; $i -lt 3; $i++) {
        $clicked = $false
        try {
            $condName = New-Object System.Windows.Automation.PropertyCondition($AE::NameProperty, 'Продолжить')
            $condType = New-Object System.Windows.Automation.PropertyCondition($AE::ControlTypeProperty, $CT::Button)
            $cond     = New-Object System.Windows.Automation.AndCondition($condName, $condType)

            $btn = $AE::RootElement.FindFirst($TS::Descendants, $cond)
            if ($btn) {
                Write-Log '  окно «Доступ к папке» — нажимаю «Продолжить»'
                [void](Invoke-Element -Element $btn)
                $clicked = $true
                Start-Sleep -Seconds 1
            }
        } catch { }

        if (-not $clicked) { return }
    }
}

#endregion

#region ------------------------------------------------------- поиск ScanOVAL

function Get-ScanOvalPath {
    if ($ExePath -and (Test-Path -LiteralPath $ExePath)) { return $ExePath }

    $candidates = @(
        (Join-Path $env:ProgramFiles 'ScanOVAL\ScanOVAL.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'ScanOVAL\ScanOVAL.exe'),
        'C:\ScanOVAL\app\ScanOVAL.exe',
        'C:\ScanOVAL\ScanOVAL.exe'
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return $c }
    }

    # по реестру
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($k in $keys) {
        $item = Get-ItemProperty $k -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -like '*ScanOVAL*' } | Select-Object -First 1
        if ($item -and $item.InstallLocation) {
            $p = Join-Path $item.InstallLocation 'ScanOVAL.exe'
            if (Test-Path -LiteralPath $p) { return $p }
        }
    }
    return $null
}

#endregion

#region --------------------------------------------------------------- сценарий

# --- калибровка: только снять дерево
if ($Calibrate) {
    $script:LogPath = Join-Path $env:TEMP 'scanoval-calibrate.log'
    Write-Log 'Режим калибровки'
    $exe = Get-ScanOvalPath
    if (-not $exe) { Write-Log 'ScanOVAL.exe не найден' 'ERR'; exit 2 }
    Write-Log ("Запуск: $exe")
    $proc = Start-Process -FilePath $exe -PassThru
    $win = Wait-Window -ProcessId $proc.Id -TimeoutSec 300
    if (-not $win) { Write-Log 'Окно не появилось' 'ERR'; exit 3 }
    Start-Sleep -Seconds 3
    Write-Tree -Caption 'главное окно' -Root $win
    Write-Log ("Лог: $($script:LogPath)")
    exit 0
}

if (-not $Job -or -not (Test-Path -LiteralPath $Job)) {
    Write-Host 'Не указан -Job (job.json) или файл не найден.'
    exit 2
}

$jobData = Get-Content -LiteralPath $Job -Raw -Encoding UTF8 | ConvertFrom-Json

$script:OutDir = $jobData.OutDir
if (-not (Test-Path -LiteralPath $script:OutDir)) {
    New-Item -ItemType Directory -Force -Path $script:OutDir | Out-Null
}
$script:LogPath    = Join-Path $script:OutDir 'runner.log'
$script:StatusPath = Join-Path $script:OutDir 'status.txt'

# лог ведём заново: иначе он копит записи всех запусков и в нём не разобраться
try { Set-Content -LiteralPath $script:LogPath -Value '' -Encoding UTF8 -ErrorAction SilentlyContinue } catch { }

Set-Status 'RUNNING'

$reportPath = Join-Path $script:OutDir $jobData.ReportFile
$timeoutMin = 90
if ($jobData.PSObject.Properties['TimeoutMin'] -and $jobData.TimeoutMin) { $timeoutMin = [int]$jobData.TimeoutMin }

Write-Log ('=' * 60)
Write-Log ("АРМ: {0} (хост {1})" -f $jobData.Arm, $jobData.Computer)
Write-Log ("Отчёт: {0}" -f $reportPath)
Write-Log ("Таймаут: {0} мин" -f $timeoutMin)

# сессия: в session 0 GUI не виден
$sessionId = (Get-Process -Id $PID).SessionId
Write-Log ("Сессия процесса: {0}" -f $sessionId)
if ($sessionId -eq 0) {
    Write-Log 'ВНИМАНИЕ: session 0 — окно ScanOVAL может быть невидимо, UIA не сработает' 'WARN'
}

$exe = Get-ScanOvalPath
if (-not $exe) {
    Write-Log 'ScanOVAL.exe не найден на этом АРМ' 'ERR'
    Set-Status 'FAILED: ScanOVAL.exe not found'
    exit 3
}
Write-Log ("Исполняемый файл: {0}" -f $exe)

try {
    # --- запуск
    Write-Log 'Запуск ScanOVAL...'
    $proc = Start-Process -FilePath $exe -PassThru
    $win = Wait-Window -ProcessId $proc.Id -TimeoutSec 300
    if (-not $win) {
        Write-Log 'Главное окно не появилось за 300 с' 'ERR'
        # диагностика: что реально запущено и в какой сессии
        try {
            $mySession = (Get-Process -Id $PID).SessionId
            Write-Log ("  сессия агента: {0}" -f $mySession)
            $procs = @(Get-Process -Name 'ScanOVAL' -ErrorAction SilentlyContinue)
            if ($procs.Count -eq 0) {
                Write-Log '  процесса ScanOVAL нет — вероятно, не запустился'
            } else {
                foreach ($pr in $procs) {
                    Write-Log ("  ScanOVAL PID={0} сессия={1} окно={2} отвечает={3}" -f $pr.Id, $pr.SessionId, $pr.MainWindowHandle, $pr.Responding)
                }
            }
            Write-Log ("  интерактивных сессий на машине: " + (@(quser 2>$null).Count))
        } catch { }
        Set-Status 'FAILED: no main window'
        exit 4
    }
    Start-Sleep -Seconds 2
    Write-Log 'Главное окно найдено'
    Write-Tree -Caption 'главное окно' -Root $win

    Close-ModalDialogs -Root $win

    # --- загрузка списка уязвимостей
    # Кнопки опознаются по классу контейнера: у них нет текстовых подписей.
    # Оба XML отдаём ОДНИМ диалогом: подсказка в окне говорит «файла/файлов»,
    # а после первой загрузки кнопка выбора перестаёт реагировать на нажатие.
    $defs = @()
    foreach ($def in @($jobData.Definitions)) {
        if (-not $def) { continue }
        if (-not (Test-Path -LiteralPath $def)) {
            Write-Log ("Файл уязвимостей недоступен: {0}" -f $def) 'WARN'
            continue
        }
        $defs += $def
    }

    if ($defs.Count -eq 0) {
        throw 'ни одного файла уязвимостей не найдено на АРМ'
    }

    foreach ($d in $defs) {
        Write-Log ("Файл уязвимостей: {0}" -f (Split-Path $d -Leaf))
    }

    # несколько файлов передаются в поле имени одной строкой, каждый в кавычках
    if ($defs.Count -eq 1) {
        $pathArg = $defs[0]
    } else {
        $pathArg = (($defs | ForEach-Object { '"' + $_ + '"' }) -join ' ')
    }

    $loadBtn = Find-ControlButton -Root $win -ControlClass 'FileOpenControl' -Index 0 -State Enabled -TimeoutSec 30
    if (-not $loadBtn) {
        Write-Tree -Caption 'нет FileOpenControl' -Root $win
        throw 'кнопка выбора файла уязвимостей не найдена'
    }

    [void](Invoke-Element -Element $loadBtn)
    Start-Sleep -Seconds 2
    Dismiss-AccessPrompt

    # InvokePattern на этой кнопке может отработать вхолостую: ошибки нет,
    # а диалог не появляется. Тогда жмём мышью по её координатам.
    $dlg = Get-FileDialog -TimeoutSec 8
    if (-not $dlg) {
        Write-Log '  диалог не появился после InvokePattern — пробую клик мышью' 'WARN'
        [void](Invoke-Element -Element $loadBtn -ForceMouse)
        Start-Sleep -Seconds 2
        Dismiss-AccessPrompt
        $dlg = Get-FileDialog -TimeoutSec 15
    }

    if (-not $dlg) {
        Write-TopWindows -Caption 'после нажатия кнопки выбора XML'
        throw 'диалог выбора файла не открылся'
    }

    Write-Log 'Диалог выбора файла открыт'
    [void](Set-FileDialogPath -DialogRoot $dlg -Path $pathArg)

    # диалог должен закрыться. Если он на месте — файлы не выбраны,
    # и дальше ждать разбора списка бессмысленно.
    Start-Sleep -Seconds 2
    $still = Get-FileDialog -TimeoutSec 2
    if ($still) {
        Write-Log '  диалог не закрылся — файлы не выбраны' 'ERR'
        Write-Tree -Caption 'диалог после ввода пути' -Root $still
        throw 'диалог выбора файла не закрылся после ввода пути'
    }
    Write-Log '  файлы выбраны, диалог закрыт'

    # список разобран, когда становится активной кнопка запуска
    Write-Log '  ожидаю разбора списка...'
    $listDeadline = (Get-Date).AddMinutes(5)
    $startBtn = $null
    $tick = 0

    while ((Get-Date) -lt $listDeadline) {
        $startBtn = Find-ControlButton -Root $win -ControlClass 'StartStopControl' -Index 0 -State Enabled -TimeoutSec 5
        if ($startBtn) { break }

        $tick++
        Write-Log ('    ...ещё разбирается, прошло {0} с' -f ($tick * 5))
    }

    if (-not $startBtn) {
        Write-Tree -Caption 'кнопка запуска не активировалась' -Root $win
        throw 'список уязвимостей не разобрался за 5 минут'
    }
    Write-Log '  список разобран'

    # --- запуск проверки
    Write-Log 'Запуск проверки...'
    $startBtn = Find-ControlButton -Root $win -ControlClass 'StartStopControl' -Index 0 -State Enabled -TimeoutSec 60
    if (-not $startBtn) {
        Write-Tree -Caption 'перед запуском проверки' -Root $win
        throw 'кнопка запуска проверки недоступна'
    }

    [void](Invoke-Element -Element $startBtn)
    Write-Log 'Проверка запущена'

    # убеждаемся, что проверка действительно пошла: кнопка старта гаснет
    $started = Find-ControlButton -Root $win -ControlClass 'StartStopControl' -Index 0 -State Disabled -TimeoutSec 120
    if (-not $started) {
        Write-Log '  кнопка старта не погасла — проверка могла не начаться' 'WARN'
    }

    # --- ожидание окончания: кнопка старта снова активна
    Write-Log ("Ожидание завершения проверки (до {0} мин)..." -f $timeoutMin)
    $deadline = (Get-Date).AddMinutes($timeoutMin)
    $finished = $false

    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Id $proc.Id -ErrorAction SilentlyContinue)) {
            throw 'ScanOVAL закрылся во время проверки'
        }

        $b = Find-ControlButton -Root $win -ControlClass 'StartStopControl' -Index 0 -State Enabled -TimeoutSec 5
        if ($b) {
            $finished = $true
            Write-Log 'Проверка завершена'
            break
        }
        Start-Sleep -Seconds 10
    }

    if (-not $finished) {
        Write-Tree -Caption 'по таймауту' -Root $win
        throw ("проверка не завершилась за {0} мин" -f $timeoutMin)
    }

    Write-Tree -Caption 'после завершения проверки' -Root $win

    # --- сохранение HTML
    # Путь в диалоге НЕ подставляем: ввод в поле ненадёжен, а имя ScanOVAL
    # всё равно генерирует своё. Даём сохранить как есть, затем забираем
    # свежий файл из папки приложения и переименовываем в нужное имя.
    Write-Log 'Сохранение HTML-отчёта...'
    $saveStarted = (Get-Date).AddSeconds(-5)

    $saveBtn = Find-ControlButton -Root $win -ControlClass 'OpenSaveReportControl' -Index 0 -State Enabled -TimeoutSec 60
    if (-not $saveBtn) {
        Write-Tree -Caption 'нет кнопки отчёта' -Root $win
        throw 'кнопка сохранения отчёта недоступна'
    }

    # окно ScanOVAL должно быть активным: иначе нажатие проходит вхолостую
    Activate-Window -Window $win

    # после активации элемент мог устареть — берём кнопку заново
    $saveBtn = Find-ControlButton -Root $win -ControlClass 'OpenSaveReportControl' -Index 0 -State Enabled -TimeoutSec 20
    if (-not $saveBtn) {
        Write-Tree -Caption 'кнопка отчёта пропала после активации окна' -Root $win
        throw 'кнопка сохранения отчёта недоступна после активации окна'
    }

    $before = @(Get-TopWindowList)

    [void](Invoke-Element -Element $saveBtn)
    Start-Sleep -Seconds 2
    Dismiss-AccessPrompt

    # диалог сохранения открывается как дочернее окно главного,
    # поэтому ищем его среди потомков, а не на рабочем столе
    $dlg = Wait-ChildDialog -Root $win -TimeoutSec 10
    if (-not $dlg) {
        Write-Log '  окно не появилось после InvokePattern — пробую клик мышью' 'WARN'
        Activate-Window -Window $win
        [void](Invoke-Element -Element $saveBtn -ForceMouse)
        Start-Sleep -Seconds 2
        Dismiss-AccessPrompt
        $dlg = Wait-ChildDialog -Root $win -TimeoutSec 15
    }

    if (-not $dlg) {
        $dlg = Wait-NewWindow -Before $before -TimeoutSec 2
    }

    if ($dlg) {
        Write-Log 'Окно сохранения открыто — подтверждаю имя по умолчанию'

        $hDlg = [IntPtr]::Zero
        try { $hDlg = [IntPtr]$dlg.Current.NativeWindowHandle } catch { }

        $clicked = $false
        if ($hDlg -ne [IntPtr]::Zero) {
            try { $clicked = [W32Dlg.Helper]::ClickOk($hDlg) } catch { }
        }

        if ($clicked) {
            Write-Log '  нажато «Сохранить» (BM_CLICK, IDOK)'
        } else {
            $ok = $null
            try {
                $cId1 = New-Object System.Windows.Automation.PropertyCondition($AE::AutomationIdProperty, '1')
                $cBtn = New-Object System.Windows.Automation.PropertyCondition($AE::ClassNameProperty, 'Button')
                $ok = $dlg.FindFirst($TS::Descendants, (New-Object System.Windows.Automation.AndCondition($cId1, $cBtn)))
            } catch { }
            if ($ok) {
                [void](Invoke-Element -Element $ok)
                Write-Log '  нажато «Сохранить» (UI Automation)'
            } else {
                Write-Tree -Caption 'в окне сохранения нет кнопки' -Root $dlg
                throw 'кнопка «Сохранить» в диалоге не найдена'
            }
        }

        # после сохранения ScanOVAL показывает окно «Отчёт сохранён» с кнопкой OK
        Start-Sleep -Seconds 2
        [void](Close-InfoDialog -Root $win -TimeoutSec 10)
    } else {
        Write-Log '  окно сохранения не появилось' 'WARN'
        Write-TopWindows -Caption 'после нажатия кнопки отчёта'
    }

    # --- забираем сохранённый файл и переносим под нужным именем
    Write-Log '  ищу сохранённый файл в папках ScanOVAL...'

    $searchDirs = @(
        'C:\ProgramData\ScanOVAL\Reports',
        'C:\ProgramData\ScanOVAL',
        $script:OutDir
    )

    $alt = $null
    $findDeadline = (Get-Date).AddSeconds(60)

    while ((Get-Date) -lt $findDeadline) {
        $candidates = @()
        foreach ($d in $searchDirs) {
            if (-not (Test-Path -LiteralPath $d)) { continue }
            try {
                $candidates += @(Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge $saveStarted -and $_.Extension -match '(?i)^\.(html|htm|mht|xml)$' })
            } catch { }
        }

        $alt = $candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($alt) { break }
        Start-Sleep -Seconds 2
    }

    if ($alt) {
        Write-Log ("  найден сохранённый файл: {0}" -f $alt.FullName)
        if ($alt.Extension -match '(?i)^\.xml$') {
            Write-Log '  ВНИМАНИЕ: сохранён XML, а не HTML — проверь формат отчёта' 'WARN'
        }
        try {
            Copy-Item -LiteralPath $alt.FullName -Destination $reportPath -Force
            Write-Log ("  перенесён в {0}" -f $reportPath)
        } catch {
            Write-Log ("  не удалось перенести файл: {0}" -f $_.Exception.Message) 'ERR'
        }
    } else {
        Write-Log '  сохранённый файл не найден ни в одной папке' 'ERR'
    }


    # --- проверка результата
    if ($dlg) { $okDeadline = (Get-Date).AddMinutes(5) }
    else      { $okDeadline = (Get-Date).AddSeconds(20) }
    while ((Get-Date) -lt $okDeadline) {
        if (Test-Path -LiteralPath $reportPath) {
            $size = (Get-Item -LiteralPath $reportPath).Length
            if ($size -gt 1024) {
                Write-Log ("Отчёт сохранён: {0} ({1:N0} КБ)" -f $reportPath, ($size / 1KB)) 'OK'
                Set-Status 'OK'
                break
            }
        }
        Start-Sleep -Seconds 3
    }

    if (-not (Test-Path -LiteralPath $reportPath)) {
        # программа могла сохранить под своим именем и в свою папку.
        # Ищем любой свежий файл: расширение заранее неизвестно.
        $candidates = @()
        foreach ($dir in @($script:OutDir, 'C:\ProgramData\ScanOVAL\Reports', 'C:\ProgramData\ScanOVAL')) {
            if (Test-Path -LiteralPath $dir) {
                $candidates += @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue |
                    Where-Object { $_.LastWriteTime -ge $saveStarted -and $_.Extension -match '(?i)^\.(html|htm|xml|mht)$' })
            }
        }

        $alt = $candidates | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($alt) {
            Write-Log ("Найден отчёт с другим именем: {0} — переношу" -f $alt.FullName) 'WARN'
            Copy-Item -LiteralPath $alt.FullName -Destination $reportPath -Force
            Set-Status 'OK'
        } else {
            Write-Log 'HTML-отчёт не создан' 'ERR'
            Set-Status 'FAILED: report not created'
            exit 8
        }
    }

} catch {
    Write-Log ("Исключение: {0}" -f $_.Exception.Message) 'ERR'
    Write-Log ($_.ScriptStackTrace)
    Set-Status ('FAILED: ' + $_.Exception.Message)
    exit 9
} finally {
    # закрываем ScanOVAL
    try {
        $p = Get-Process -Name 'ScanOVAL' -ErrorAction SilentlyContinue
        if ($p) {
            foreach ($x in $p) {
                if ($x.MainWindowHandle -ne 0) {
                    try { [void]$x.CloseMainWindow() } catch { }
                }
            }
            Start-Sleep -Seconds 3
            Get-Process -Name 'ScanOVAL' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        }
    } catch { }
}

Write-Log 'Агент завершил работу'
exit 0
