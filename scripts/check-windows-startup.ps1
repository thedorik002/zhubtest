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
      if ($app.MainWindowHandle.ToInt64() -ne 0 -and $app.Responding) {
        if ($null -eq $visibleSince) {
          $visibleSince = $timer.Elapsed
          $handle = $app.MainWindowHandle
        }
        if ($app.MainWindowHandle -ne $handle) { throw 'Window was recreated' }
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
