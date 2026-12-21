# Process.MainWindowHandle can change when WebView2 opens an auxiliary window.
# Track the visible Tauri window by process and configured title instead.
$title = (Get-Content src-tauri/tauri.conf.json -Raw | ConvertFrom-Json).app.windows[0].title
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class ZHubWindow {
    private delegate bool Visit(IntPtr hwnd, IntPtr data);
    [DllImport("user32.dll")] static extern bool EnumWindows(Visit visit, IntPtr data);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint pid);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr hwnd, StringBuilder text, int size);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")] static extern bool IsHungAppWindow(IntPtr hwnd);
    public static IntPtr Find(uint pid, string title) {
        IntPtr found = IntPtr.Zero;
        EnumWindows((hwnd, data) => {
            GetWindowThreadProcessId(hwnd, out uint owner);
            if (owner != pid || !IsWindowVisible(hwnd)) return true;
            var text = new StringBuilder(256);
            GetWindowText(hwnd, text, text.Capacity);
            if (text.ToString() != title || IsHungAppWindow(hwnd)) return true;
            found = hwnd;
            return false;
        }, IntPtr.Zero);
        return found;
    }
}
'@

foreach ($mode in @('normal', 'recovery')) {
  $options = @{ FilePath = 'target/release/zhub.exe'; PassThru = $true }
  if ($mode -eq 'recovery') { $options.ArgumentList = '--safe-window' }
  $app = $null
  try {
    $app = Start-Process @options
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $visibleSince = $null
    while ($timer.Elapsed.TotalSeconds -lt 45) {
      $app.Refresh()
      if ($app.HasExited) { throw "ZHub exited: $($app.ExitCode)" }
      $current = [ZHubWindow]::Find($app.Id, $title)
      if ($current -ne [IntPtr]::Zero) {
        if ($null -eq $visibleSince) {
          $visibleSince = $timer.Elapsed
          $handle = $current
        }
        if ($current -ne $handle) { throw 'Window was recreated' }
        if (($timer.Elapsed - $visibleSince).TotalSeconds -ge 8) { break }
      } elseif ($null -ne $visibleSince) { throw 'Window disappeared or hung' }
      Start-Sleep -Milliseconds 250
    }
    if ($timer.Elapsed.TotalSeconds -ge 45) { throw "No stable $mode window" }
    Write-Host "::notice::Stable $mode window"
  } catch {
    $events = Get-Content "$env:LOCALAPPDATA/zhub/window-startup.log" -Tail 8 -ErrorAction SilentlyContinue
    Write-Host "::error::ZHub $mode at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message) | $($events -join ' / ')"
    throw
  } finally {
    Get-Content "$env:LOCALAPPDATA/zhub/window-startup.log" -ErrorAction SilentlyContinue
    if ($app -and !$app.HasExited) {
      $app.Kill($true)
      if (!$app.WaitForExit(5000)) { throw "ZHub did not stop after $mode test" }
    }
  }
}
