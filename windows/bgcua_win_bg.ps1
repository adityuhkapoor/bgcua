<#
.SYNOPSIS
    bgcua zero-console Windows Session-1 background browser helper.

.DESCRIPTION
    1. Probes local Chromium/Edge/Brave/Vivaldi remote debugging endpoints (CDP /json/list)
       and performs pure loopback WebSocket Runtime.evaluate calls for invisible,
       even-when-minimized tab text, Shadow-DOM, and read-only tree extraction.
    2. Falls back to strictly read-only System.Windows.Automation (UIA) targeting background
       browser HWNDs without activating windows, altering focus, or moving the pointer.
    3. Enforces a Windows Foreground Guard using GetForegroundWindow() before and after
       execution, failing loudly with FOREGROUND_LEAK_DETECTED if the foreground HWND changes.
    4. Atomically cleans up temporary scheduled task and script artifacts in a finally block.
#>
[CmdletBinding()]
param(
    [ValidateSet('probe', 'tabs', 'text', 'tree')]
    [string]$Op = 'text',
    [string]$OutPath = '',
    [string]$CdpPorts = '9222,9223,9333,9224,9225',
    [string]$Browser = '',
    [string]$TitleContains = '',
    [string]$UrlContains = '',
    [int]$MaxChars = 20000,
    [int]$MaxNodes = 400,
    [int]$MaxDepth = 28,
    [switch]$InteractiveOnly,
    [int]$TimeoutMs = 15000,
    [string]$TaskName = '',
    [switch]$KeepArtifacts
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$sw = [System.Diagnostics.Stopwatch]::StartNew()

# Read-only foreground inspection P/Invoke only (zero mutating window or input calls).
$fgTypeDef = @'
using System;
using System.Runtime.InteropServices;

public static class BgcuaWinFg {
    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

    public static long HwndValue(IntPtr h) {
        return h.ToInt64();
    }

    public static uint PidForHwnd(IntPtr h) {
        if (h == IntPtr.Zero) return 0;
        uint pid = 0;
        GetWindowThreadProcessId(h, out pid);
        return pid;
    }
}
'@

if (-not ('BgcuaWinFg' -as [type])) {
    Add-Type -TypeDefinition $fgTypeDef -Language CSharp | Out-Null
}

function Get-FgSnapshot {
    $h = [BgcuaWinFg]::GetForegroundWindow()
    $hwnd = [BgcuaWinFg]::HwndValue($h)
    $pidVal = [BgcuaWinFg]::PidForHwnd($h)
    return [pscustomobject]@{
        hwnd = $hwnd
        pid  = $pidVal
    }
}

function Write-ResultJson {
    param([hashtable]$Payload)
    $json = $Payload | ConvertTo-Json -Depth 12 -Compress
    if (-not [string]::IsNullOrWhiteSpace($OutPath)) {
        $parent = Split-Path -Parent $OutPath
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        }
        $tmpPath = "$OutPath.tmp"
        [System.IO.File]::WriteAllText($tmpPath, $json, [System.Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $tmpPath -Destination $OutPath -Force
    } else {
        Write-Output $json
    }
}

function Test-LoopbackWsUrl {
    param([string]$WsUrl)
    if ([string]::IsNullOrWhiteSpace($WsUrl)) { return $false }
    $low = $WsUrl.Trim().ToLowerInvariant()
    return ($low.StartsWith('ws://127.0.0.1:') -or $low.StartsWith('ws://localhost:') -or $low.StartsWith('ws://[::1]:'))
}

function Get-CandidateCdpPorts {
    param([string]$PortsCsv)
    $set = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($tok in ($PortsCsv -split ',')) {
        $n = 0
        if ([int]::TryParse($tok.Trim(), [ref]$n) -and $n -gt 0 -and $n -le 65535) {
            [void]$set.Add($n)
        }
    }
    try {
        $procs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -and $_.CommandLine -match '--remote-debugging-port[= ](\d+)' }
        foreach ($p in $procs) {
            if ($p.CommandLine -match '--remote-debugging-port[= ](\d+)') {
                $dp = [int]$matches[1]
                if ($dp -gt 0 -and $dp -le 65535) { [void]$set.Add($dp) }
            }
        }
    } catch {
    }
    $localApp = $env:LOCALAPPDATA
    if ($localApp) {
        $activePortFiles = @(
            (Join-Path $localApp 'Google\Chrome\User Data\DevToolsActivePort'),
            (Join-Path $localApp 'Microsoft\Edge\User Data\DevToolsActivePort'),
            (Join-Path $localApp 'BraveSoftware\Brave-Browser\User Data\DevToolsActivePort'),
            (Join-Path $localApp 'Vivaldi\User Data\DevToolsActivePort')
        )
        foreach ($apf in $activePortFiles) {
            if (Test-Path -LiteralPath $apf) {
                $firstLine = (Get-Content -LiteralPath $apf -TotalCount 1 -ErrorAction SilentlyContinue)
                $fp = 0
                if ($firstLine -and [int]::TryParse($firstLine.Trim(), [ref]$fp) -and $fp -gt 0 -and $fp -le 65535) {
                    [void]$set.Add($fp)
                }
            }
        }
    }
    return @($set | Sort-Object)
}

function Get-CdpTargets {
    param([int[]]$Ports)
    $all = @()
    foreach ($port in $Ports) {
        $uri = "http://127.0.0.1:$port/json/list"
        try {
            $resp = Invoke-RestMethod -Uri $uri -Method Get -TimeoutSec 2 -ErrorAction Stop
            foreach ($t in @($resp)) {
                if ($null -eq $t) { continue }
                $ws = [string]$t.webSocketDebuggerUrl
                $ttype = [string]$t.type
                $url = [string]$t.url
                $title = [string]$t.title
                if ($ttype.ToLowerInvariant() -ne 'page') { continue }
                if (-not (Test-LoopbackWsUrl -WsUrl $ws)) { continue }
                $uLow = $url.ToLowerInvariant()
                if ($uLow.StartsWith('devtools://') -or $uLow.StartsWith('chrome-extension://') -or $uLow.StartsWith('edge://extensions')) { continue }
                $all += [pscustomobject]@{
                    id                   = [string]$t.id
                    type                 = $ttype
                    title                = $title
                    url                  = $url
                    webSocketDebuggerUrl = $ws
                    port                 = $port
                }
            }
        } catch {
        }
    }
    return $all
}

function Select-CdpTarget {
    param(
        [object[]]$Targets,
        [string]$TitleFilter,
        [string]$UrlFilter
    )
    $filtered = @($Targets | Where-Object {
        $ok = $true
        if ($TitleFilter -and $_.title.ToLowerInvariant().IndexOf($TitleFilter.ToLowerInvariant()) -lt 0) { $ok = $false }
        if ($UrlFilter -and $_.url.ToLowerInvariant().IndexOf($UrlFilter.ToLowerInvariant()) -lt 0) { $ok = $false }
        $ok
    })
    if ($filtered.Count -eq 0) { return $null }
    foreach ($cand in $filtered) {
        $u = $cand.url.Trim().ToLowerInvariant()
        if ($u -ne '' -and $u -ne 'about:blank' -and -not $u.StartsWith('chrome://newtab') -and -not $u.StartsWith('edge://newtab')) {
            return $cand
        }
    }
    return $filtered[0]
}

function Invoke-CdpEvaluate {
    param(
        [string]$WsUrl,
        [string]$Expression,
        [int]$EvalTimeoutMs = 8000
    )
    if (-not (Test-LoopbackWsUrl -WsUrl $WsUrl)) {
        throw "Refusing non-loopback CDP WebSocket URL: $WsUrl"
    }
    $ws = [System.Net.WebSockets.ClientWebSocket]::new()
    $cts = [System.Threading.CancellationTokenSource]::new($EvalTimeoutMs)
    try {
        $ws.ConnectAsync([System.Uri]::new($WsUrl), $cts.Token).GetAwaiter().GetResult()
        $reqId = 1
        $payloadObj = @{
            id     = $reqId
            method = 'Runtime.evaluate'
            params = @{
                expression    = $Expression
                returnByValue = $true
                awaitPromise  = $true
                userGesture   = $false
            }
        }
        $payloadBytes = [System.Text.Encoding]::UTF8.GetBytes(($payloadObj | ConvertTo-Json -Depth 6 -Compress))
        $sendSeg = [System.ArraySegment[byte]]::new($payloadBytes)
        $ws.SendAsync($sendSeg, [System.Net.WebSockets.WebSocketMessageType]::Text, $true, $cts.Token).GetAwaiter().GetResult()

        $recvBuf = New-Object byte[] 65536
        while ($ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
            $ms = [System.IO.MemoryStream]::new()
            do {
                $seg = [System.ArraySegment[byte]]::new($recvBuf)
                $res = $ws.ReceiveAsync($seg, $cts.Token).GetAwaiter().GetResult()
                if ($res.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
                    return $null
                }
                if ($res.Count -gt 0) {
                    $ms.Write($recvBuf, 0, $res.Count)
                }
            } while (-not $res.EndOfMessage)
            $msgText = [System.Text.Encoding]::UTF8.GetString($ms.ToArray())
            $ms.Dispose()
            $msgObj = $msgText | ConvertFrom-Json
            if ($msgObj.PSObject.Properties['id'] -and [int]$msgObj.id -eq $reqId) {
                if ($msgObj.PSObject.Properties['error']) {
                    throw "CDP error: $($msgObj.error.message)"
                }
                if ($msgObj.result -and $msgObj.result.result) {
                    return $msgObj.result.result.value
                }
                return $null
            }
        }
        return $null
    } finally {
        try {
            if ($ws.State -eq [System.Net.WebSockets.WebSocketState]::Open) {
                $closeCts = [System.Threading.CancellationTokenSource]::new(500)
                $ws.CloseAsync([System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure, '', $closeCts.Token).GetAwaiter().GetResult()
                $closeCts.Dispose()
            }
        } catch {
        }
        $ws.Dispose()
        $cts.Dispose()
    }
}

function Get-BrowserWindowFallbackUia {
    param(
        [string]$OpMode,
        [string]$BrowserFilter,
        [string]$TitleFilter,
        [int]$CharsLimit,
        [int]$NodesLimit,
        [int]$DepthLimit,
        [bool]$OnlyInteractive
    )
    Add-Type -AssemblyName UIAutomationClient | Out-Null
    Add-Type -AssemblyName UIAutomationTypes | Out-Null

    $allowedNames = @('chrome', 'msedge', 'brave', 'vivaldi', 'opera', 'chromium')
    if (-not [string]::IsNullOrWhiteSpace($BrowserFilter)) {
        $bf = $BrowserFilter.Trim().ToLowerInvariant()
        $allowedNames = @($allowedNames | Where-Object { $_ -like "*$bf*" })
        if ($allowedNames.Count -eq 0) { $allowedNames = @($bf) }
    }

    $candidates = Get-Process -ErrorAction SilentlyContinue |
        Where-Object {
            $_.MainWindowHandle -ne [IntPtr]::Zero -and
            ($allowedNames -contains $_.ProcessName.ToLowerInvariant())
        }

    $targetProc = $null
    foreach ($p in $candidates) {
        $wt = [string]$p.MainWindowTitle
        if ($TitleFilter -and $wt.ToLowerInvariant().IndexOf($TitleFilter.ToLowerInvariant()) -lt 0) { continue }
        $targetProc = $p
        break
    }

    if ($null -eq $targetProc) {
        return [pscustomobject]@{
            ok         = $false
            method     = 'uia_readonly'
            targetHwnd = 0
            targetPid  = 0
            message    = 'No matching background browser window found'
            text       = ''
            tree       = $null
        }
    }

    $hwndPtr = $targetProc.MainWindowHandle
    $targetHwnd = [BgcuaWinFg]::HwndValue($hwndPtr)
    $targetPid = [int]$targetProc.Id

    # Strictly read-only UIA traversal from background HWND (never focuses or activates).
    $root = [System.Windows.Automation.AutomationElement]::FromHandle($hwndPtr)
    $walker = [System.Windows.Automation.TreeWalker]::ContentViewWalker

    if ($OpMode -eq 'tabs') {
        return [pscustomobject]@{
            ok         = $true
            method     = 'uia_readonly'
            targetHwnd = $targetHwnd
            targetPid  = $targetPid
            tabs       = @([pscustomobject]@{
                id    = "hwnd-$targetHwnd"
                title = [string]$targetProc.MainWindowTitle
                url   = ''
                hwnd  = $targetHwnd
                pid   = $targetPid
            })
        }
    }

    $textParts = [System.Collections.Generic.List[string]]::new()
    $treeNodes = [System.Collections.Generic.List[object]]::new()
    $totalChars = 0

    $queue = [System.Collections.Generic.Queue[object]]::new()
    $queue.Enqueue([pscustomobject]@{ el = $root; depth = 0 })

    while ($queue.Count -gt 0 -and $treeNodes.Count -lt $NodesLimit) {
        $item = $queue.Dequeue()
        $el = $item.el
        $depth = $item.depth
        if ($null -eq $el -or $depth -gt $DepthLimit) { continue }

        $name = ''
        $ctrlType = ''
        $val = ''
        $isInteractive = $false
        $rx = 0; $ry = 0; $rw = 0; $rh = 0
        try {
            $cur = $el.Current
            $name = [string]$cur.Name
            $ctrlType = [string]$cur.ControlType.ProgrammaticName
            $rect = $cur.BoundingRectangle
            if (-not $rect.IsEmpty) {
                $rx = [int][Math]::Round($rect.X)
                $ry = [int][Math]::Round($rect.Y)
                $rw = [int][Math]::Round($rect.Width)
                $rh = [int][Math]::Round($rect.Height)
            }
            $isInteractive = ($ctrlType -match 'Button|Hyperlink|Edit|ComboBox|CheckBox|RadioButton|TabItem|MenuItem|ListItem')
        } catch {
            continue
        }

        if ($OpMode -eq 'text' -and $totalChars -lt $CharsLimit) {
            if (-not [string]::IsNullOrWhiteSpace($name)) {
                $textParts.Add($name.Trim())
                $totalChars += $name.Length + 1
            }
            $valPat = $null
            try {
                if ($el.TryGetCurrentPattern([System.Windows.Automation.ValuePattern]::Pattern, [ref]$valPat)) {
                    $v = [string]$valPat.Current.Value
                    if (-not [string]::IsNullOrWhiteSpace($v)) {
                        $val = $v
                        $textParts.Add($v.Trim())
                        $totalChars += $v.Length + 1
                    }
                }
            } catch {
            }
        }

        if ($OpMode -eq 'tree') {
            if ((-not $OnlyInteractive) -or $isInteractive) {
                if ($isInteractive -or -not [string]::IsNullOrWhiteSpace($name)) {
                    $treeNodes.Add([pscustomobject]@{
                        id    = "u$($treeNodes.Count + 1)"
                        role  = $ctrlType
                        name  = $name
                        value = $val
                        depth = $depth
                        rect  = [pscustomobject]@{ x = $rx; y = $ry; w = $rw; h = $rh }
                    })
                }
            }
        }

        if ($depth -lt $DepthLimit) {
            try {
                $child = $walker.GetFirstChild($el)
                while ($null -ne $child -and ($treeNodes.Count -lt $NodesLimit) -and ($totalChars -lt ($CharsLimit * 2))) {
                    $queue.Enqueue([pscustomobject]@{ el = $child; depth = ($depth + 1) })
                    $child = $walker.GetNextSibling($child)
                }
            } catch {
            }
        }
    }

    $joined = ($textParts -join "`n")
    $truncated = $false
    if ($joined.Length -gt $CharsLimit) {
        $joined = $joined.Substring(0, $CharsLimit)
        $truncated = $true
    }

    return [pscustomobject]@{
        ok         = $true
        method     = 'uia_readonly'
        targetHwnd = $targetHwnd
        targetPid  = $targetPid
        title      = [string]$targetProc.MainWindowTitle
        text       = $joined
        truncated  = $truncated
        tree       = [pscustomobject]@{
            title = [string]$targetProc.MainWindowTitle
            nodes = @($treeNodes)
        }
    }
}

$shadowTextJs = @'
(() => {
  const out = [];
  const skip = new Set(['SCRIPT','STYLE','NOSCRIPT','TEMPLATE','SVG']);
  const walk = (root) => {
    if (!root) return;
    const tw = document.createTreeWalker(root, NodeFilter.SHOW_ELEMENT | NodeFilter.SHOW_TEXT);
    let n = tw.nextNode();
    while (n) {
      if (n.nodeType === 3) {
        const p = n.parentElement;
        if (p && !skip.has(p.tagName)) {
          const t = (n.nodeValue || '').trim();
          if (t) out.push(t);
        }
      } else if (n.nodeType === 1) {
        if (n.shadowRoot) walk(n.shadowRoot);
        if (n.tagName === 'IFRAME') {
          try { if (n.contentDocument) walk(n.contentDocument); } catch (_) {}
        }
      }
      n = tw.nextNode();
    }
  };
  walk(document.body || document.documentElement);
  return { title: document.title || '', url: location.href || '', text: out.join('\n') };
})()
'@

$shadowTreeJsTemplate = @'
(() => {
  const nodes = [];
  const interactive = new Set(['A','BUTTON','INPUT','SELECT','TEXTAREA','SUMMARY','OPTION']);
  const maxNodes = __MAX_NODES__;
  const maxDepth = __MAX_DEPTH__;
  const interactiveOnly = __INTERACTIVE_ONLY__;
  const walk = (root, depth) => {
    if (!root || depth > maxDepth || nodes.length >= maxNodes) return;
    const kids = root.children || [];
    for (let i = 0; i < kids.length && nodes.length < maxNodes; i++) {
      const el = kids[i];
      const tag = (el.tagName || '').toUpperCase();
      if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'NOSCRIPT' || tag === 'TEMPLATE') continue;
      const role = el.getAttribute('role') || tag.toLowerCase();
      const label = (el.getAttribute('aria-label') || el.getAttribute('placeholder') || el.getAttribute('title') || '').trim();
      const isInt = interactive.has(tag) || el.hasAttribute('onclick') || (el.getAttribute('tabindex') !== null && el.getAttribute('tabindex') !== '-1') || ['button','link','textbox','checkbox','radio','combobox','tab','menuitem'].includes(role);
      const val = (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') ? (el.value || '') : '';
      const rawText = (el.childNodes.length === 1 && el.childNodes[0].nodeType === 3) ? (el.childNodes[0].nodeValue || '').trim() : '';
      if (!interactiveOnly || isInt) {
        if (isInt || label || rawText) {
          const r = el.getBoundingClientRect ? el.getBoundingClientRect() : {x:0,y:0,width:0,height:0};
          nodes.push({ id: 'w' + (nodes.length + 1), role, name: label || rawText.slice(0, 120), value: val, depth, rect: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) } });
        }
      }
      if (el.shadowRoot) walk(el.shadowRoot, depth + 1);
      walk(el, depth + 1);
    }
  };
  walk(document.body || document.documentElement, 0);
  return { title: document.title || '', url: location.href || '', nodes };
})()
'@

$beforeFg = Get-FgSnapshot
$targetHwnd = 0L
$targetPid = 0
$result = @{
    op       = $Op
    ok       = $false
    method   = 'none'
    message  = ''
    targets  = @()
    text     = ''
    tree     = $null
}

try {
    $ports = Get-CandidateCdpPorts -PortsCsv $CdpPorts
    $cdpTargets = @(Get-CdpTargets -Ports $ports)

    if ($Op -eq 'probe') {
        $result.ok = $true
        $result.method = 'cdp_probe'
        $result.cdpPorts = @($ports)
        $result.cdpAvailable = ($cdpTargets.Count -gt 0)
        $result.targets = @($cdpTargets)
    } elseif ($cdpTargets.Count -gt 0) {
        if ($Op -eq 'tabs') {
            $result.ok = $true
            $result.method = 'cdp'
            $result.targets = @($cdpTargets)
        } else {
            $chosen = Select-CdpTarget -Targets $cdpTargets -TitleFilter $TitleContains -UrlFilter $UrlContains
            if ($null -ne $chosen) {
                $evalTimeout = [Math]::Max(1000, [Math]::Min($TimeoutMs, 10000))
                if ($Op -eq 'text') {
                    $val = Invoke-CdpEvaluate -WsUrl $chosen.webSocketDebuggerUrl -Expression $shadowTextJs -EvalTimeoutMs $evalTimeout
                    $txt = if ($val -and $val.text) { [string]$val.text } else { '' }
                    $trunc = $false
                    if ($txt.Length -gt $MaxChars) {
                        $txt = $txt.Substring(0, $MaxChars)
                        $trunc = $true
                    }
                    $result.ok = $true
                    $result.method = 'cdp_ws'
                    $result.tabId = $chosen.id
                    $result.title = if ($val -and $val.title) { [string]$val.title } else { $chosen.title }
                    $result.url = if ($val -and $val.url) { [string]$val.url } else { $chosen.url }
                    $result.text = $txt
                    $result.truncated = $trunc
                } elseif ($Op -eq 'tree') {
                    $ioLiteral = if ($InteractiveOnly.IsPresent) { 'true' } else { 'false' }
                    $expr = $shadowTreeJsTemplate.Replace('__MAX_NODES__', "$MaxNodes").Replace('__MAX_DEPTH__', "$MaxDepth").Replace('__INTERACTIVE_ONLY__', $ioLiteral)
                    $val = Invoke-CdpEvaluate -WsUrl $chosen.webSocketDebuggerUrl -Expression $expr -EvalTimeoutMs $evalTimeout
                    $result.ok = $true
                    $result.method = 'cdp_ws'
                    $result.tabId = $chosen.id
                    $result.title = if ($val -and $val.title) { [string]$val.title } else { $chosen.title }
                    $result.url = if ($val -and $val.url) { [string]$val.url } else { $chosen.url }
                    $result.tree = $val
                }
            }
        }
    }

    if (-not $result.ok -and $Op -ne 'probe') {
        $uia = Get-BrowserWindowFallbackUia `
            -OpMode $Op `
            -BrowserFilter $Browser `
            -TitleFilter $TitleContains `
            -CharsLimit $MaxChars `
            -NodesLimit $MaxNodes `
            -DepthLimit $MaxDepth `
            -OnlyInteractive $InteractiveOnly.IsPresent
        $targetHwnd = [long]$uia.targetHwnd
        $targetPid = [int]$uia.targetPid
        $result.ok = [bool]$uia.ok
        $result.method = [string]$uia.method
        if ($uia.PSObject.Properties['message']) { $result.message = [string]$uia.message }
        if ($uia.PSObject.Properties['title']) { $result.title = [string]$uia.title }
        if ($uia.PSObject.Properties['text']) { $result.text = [string]$uia.text }
        if ($uia.PSObject.Properties['truncated']) { $result.truncated = [bool]$uia.truncated }
        if ($uia.PSObject.Properties['tree']) { $result.tree = $uia.tree }
        if ($uia.PSObject.Properties['tabs']) { $result.targets = @($uia.tabs) }
    }
} catch {
    $result.ok = $false
    $result.message = [string]$_.Exception.Message
} finally {
    $afterFg = Get-FgSnapshot
    $result.beforeHwnd = $beforeFg.hwnd
    $result.afterHwnd = $afterFg.hwnd
    $result.beforePid = $beforeFg.pid
    $result.afterPid = $afterFg.pid
    $result.targetHwnd = $targetHwnd
    $result.targetPid = $targetPid
    $result.elapsedMs = [Math]::Round($sw.Elapsed.TotalMilliseconds, 1)

    if (($beforeFg.hwnd -ne 0 -or $afterFg.hwnd -ne 0) -and ($beforeFg.hwnd -ne $afterFg.hwnd)) {
        $kind = if ($targetHwnd -ne 0 -and $afterFg.hwnd -eq $targetHwnd) {
            'target_window_activated'
        } elseif ($targetPid -ne 0 -and $beforeFg.pid -ne $targetPid -and $afterFg.pid -eq $targetPid) {
            'target_process_foregrounded'
        } else {
            'foreground_hwnd_changed'
        }
        $result.ok = $false
        $result.foregroundLeak = $true
        $result.errorCode = 'FOREGROUND_LEAK_DETECTED'
        $result.leak = @{
            kind       = $kind
            op         = $Op
            method     = $result.method
            beforeHwnd = $beforeFg.hwnd
            afterHwnd  = $afterFg.hwnd
            beforePid  = $beforeFg.pid
            afterPid   = $afterFg.pid
            targetHwnd = $targetHwnd
            targetPid  = $targetPid
            action     = 'FILE_BGCUA_PR'
        }
        $result.message = "FOREGROUND_LEAK_DETECTED ($kind) during Windows op=$Op (beforeHwnd=$($beforeFg.hwnd), afterHwnd=$($afterFg.hwnd))."
    } else {
        $result.foregroundLeak = $false
    }

    Write-ResultJson -Payload $result

    if (-not $KeepArtifacts.IsPresent) {
        if (-not [string]::IsNullOrWhiteSpace($TaskName)) {
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
        }
        $selfPath = $MyInvocation.MyCommand.Path
        if ($selfPath -and (Test-Path -LiteralPath $selfPath) -and ($selfPath -like '*\bgcua-*')) {
            Remove-Item -LiteralPath $selfPath -Force -ErrorAction SilentlyContinue
        }
    }
}
