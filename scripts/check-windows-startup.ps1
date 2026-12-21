# Process.MainWindowHandle can change when WebView2 opens an auxiliary window.
# Track the visible Tauri window by process and configured title instead.
$title = (Get-Content src-tauri/tauri.conf.json -Raw | ConvertFrom-Json).app.windows[0].title
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class ZHubWindow {
    [DllImport("user32.dll")] public static extern bool PostMessageW(IntPtr hwnd, uint msg, IntPtr w, IntPtr l);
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

# Keep a handle open after killing the owner to reproduce an abandoned mutex.
$held = $null
try {
  foreach ($mode in @('normal', 'relaunch', 'recovery')) {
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
      if ($mode -eq 'normal') {
        $held = [Threading.Mutex]::OpenExisting('io.github.othoryel.zhub-sim')
      } elseif ($mode -eq 'relaunch') {
        # Close to tray, then verify a second launch restores this same process.
        if (![ZHubWindow]::PostMessageW($handle, 0x0010, [IntPtr]::Zero, [IntPtr]::Zero)) {
          throw 'Could not request close to tray'
        }
        $timer.Restart()
        while ([ZHubWindow]::Find($app.Id, $title) -ne [IntPtr]::Zero) {
          if ($timer.Elapsed.TotalSeconds -gt 10) { throw 'Window did not close to tray' }
          Start-Sleep -Milliseconds 100
        }
        $second = Start-Process @options
        try {
          if (!$second.WaitForExit(10000) -or $second.ExitCode -ne 0) { throw 'Duplicate process did not exit cleanly' }
          $timer.Restart()
          while ([ZHubWindow]::Find($app.Id, $title) -eq [IntPtr]::Zero) {
            if ($app.HasExited -or $timer.Elapsed.TotalSeconds -gt 30) { throw 'Second launch did not restore original window' }
            Start-Sleep -Milliseconds 100
          }
          Write-Host '::notice::Restored original process after tray close'
        } finally {
          if (!$second.HasExited) { $second.Kill($true) }
        }
      }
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
} finally {
  if ($held) { $held.Dispose() }
}
