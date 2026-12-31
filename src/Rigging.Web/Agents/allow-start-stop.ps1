# Lets Rigging start, stop, restart and remove containers on this computer. It adds two rules to the Docker socket
# proxy that Rigging's agent uses and restarts only that proxy. A compose file is backed up first and put back if
# anything goes wrong. Running it again changes nothing more. No blank lines below: an old console would stop at one.
& {
  $ErrorActionPreference = 'Continue'
  $post = '-allowPOST=(/v[\d.]+)?/containers/[a-zA-Z0-9][a-zA-Z0-9_.-]*/(start|stop|restart)'
  $delete = '-allowDELETE=(/v[\d.]+)?/(containers|networks)/[a-zA-Z0-9][a-zA-Z0-9_.-]*'
  # Every byte of a compose file reads and writes back as itself.
  $bytes = [Text.Encoding]::GetEncoding(28591)
  function Nothing($why) { Write-Host "Nothing was changed: $why" }
  function Test-Both($text) { $all = $text -join "`n"; $all.Contains($post) -and $all.Contains($delete) }
  function Test-Exists($container) { [bool](docker ps -aq --filter "name=^/$container`$") }
  function Get-Info($id) {
    $json = docker inspect $id | Out-String
    if ($LASTEXITCODE -eq 0) { $all = $json | ConvertFrom-Json; $all[0] }
  }
  # Up, not restarting, after a few seconds: a proxy that refuses its rules exits at once.
  function Test-Up($id) {
    Start-Sleep 5
    if (-not $id) { return $false }
    $info = Get-Info $id
    [bool]($info -and $info.State.Running -and -not $info.State.Restarting -and $info.RestartCount -eq 0)
  }
  function Get-Indent($line) { $line.Length - $line.TrimStart(' ').Length }
  function Get-Text($line) { ($line.TrimStart(' ') -creplace '[ \t]+#.*$', '') -creplace '[ \t]+$', '' }
  # Finds the service's "command:" list. Code 0: Text is the file with the lines in $add after its last item.
  # Code 2: the service sets no command in this file. Code 3: it isn't a plain list.
  function Edit-Compose($file, $service, $add) {
    $raw = $bytes.GetString([IO.File]::ReadAllBytes($file)).Split("`n")
    $line = @($raw | ForEach-Object { $_.TrimEnd("`r") })
    $line[0] = $line[0] -creplace '^\xEF\xBB\xBF', ''
    $skip = '^[ \t]*(#.*)?$'
    $i = 0
    while ($i -lt $line.Count -and $line[$i] -cnotmatch '^services:[ \t]*(#.*)?$') { $i++ }
    $depth = 0; $at = -1
    for ($j = $i + 1; $j -lt $line.Count; $j++) {
      if ($line[$j] -cmatch $skip) { continue }
      $n = Get-Indent $line[$j]
      if ($n -eq 0) { break }
      if (-not $depth) { $depth = $n }
      if ($n -eq $depth -and @("${service}:", "`"${service}`":", "'${service}':") -ccontains (Get-Text $line[$j])) { $at = $j; break }
    }
    if ($at -lt 0) { return @{ Code = 2 } }
    $key = 0; $k = -1
    for ($j = $at + 1; $j -lt $line.Count; $j++) {
      if ($line[$j] -cmatch $skip) { continue }
      $n = Get-Indent $line[$j]
      if ($n -le $depth) { break }
      if (-not $key) { $key = $n }
      if ($n -eq $key -and (Get-Text $line[$j]) -cmatch '^command:') { $k = $j; break }
    }
    if ($k -lt 0) { return @{ Code = 2 } }
    if ((Get-Text $line[$k]) -cne 'command:') { return @{ Code = 3 } }
    $last = -1; $item = 0
    for ($m = $k + 1; $m -lt $line.Count; $m++) {
      if ($line[$m] -cmatch $skip) { continue }
      $n = Get-Indent $line[$m]
      if ($n -ge $key -and (Get-Text $line[$m]) -cmatch '^-([ \t]|$)' -and ($last -lt 0 -or $n -eq $item)) { $item = $n; $last = $m }
      elseif ($last -ge 0 -and $n -gt $item) { $last = $m }
      else { break }
    }
    if ($last -lt 0) { return @{ Code = 3 } }
    $end = ''; if ($raw[$last] -cmatch "`r$") { $end = "`r" }
    $new = @($raw[0..$last]) + @($add | ForEach-Object { (' ' * $item) + $_ + $end }) + @($raw | Select-Object -Skip ($last + 1))
    @{ Code = 0; Text = $new -join "`n" }
  }
  $encoding = [Console]::OutputEncoding
  try {
    try { [Console]::OutputEncoding = New-Object Text.UTF8Encoding($false) } catch { }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { Nothing "Docker can't be reached. Start Docker on this computer and run this again."; return }
    # A run that was cut off may have left the proxy set aside under another name. The new one is only kept if it's up.
    if (Test-Exists 'rigging-docker-proxy-before') {
      if ((Test-Exists 'rigging-docker-proxy') -and (Test-Up 'rigging-docker-proxy')) { docker rm -f rigging-docker-proxy-before | Out-Null }
      else {
        if (Test-Exists 'rigging-docker-proxy') { docker rm -f rigging-docker-proxy | Out-Null }
        docker rename rigging-docker-proxy-before rigging-docker-proxy
        docker start rigging-docker-proxy | Out-Null
      }
    }
    $agent = @(docker ps -aq --filter 'name=^/rigging-agent$')[0]
    if (-not $agent) { Nothing "there's no rigging-agent container here. Run this on the host it's for."; return }
    $info = Get-Info $agent
    $socket = @($info.Config.Env | Where-Object { $_ -clike 'DOCKER_HOST=unix://*' })[0]
    if (-not $socket) { Write-Host "This agent talks to Docker directly, with no proxy in between, so there's nothing to add."; return }
    $socket = $socket.Substring('DOCKER_HOST=unix://'.Length)
    # The proxy is the container that shares the folder the agent reaches its socket through.
    $folder = $socket.Substring(0, $socket.LastIndexOf('/'))
    $shared = @($info.Mounts | Where-Object { $_.Destination -ceq $folder })[0].Source
    if (-not $shared) { Nothing "the folder the agent reaches its proxy through isn't mounted."; return }
    $found = @(foreach ($id in @(docker ps -aq)) {
      if ($id -eq $agent) { continue }
      $other = Get-Info $id
      if (@($other.Mounts | ForEach-Object { $_.Source }) -ccontains $shared -and @($other.Config.Cmd) -clike '-proxysocketendpoint=*') { $other }
    })
    if ($found.Count -gt 1) { Nothing "more than one socket proxy serves this agent."; return }
    if ($found.Count -eq 0) { Nothing "the socket proxy the agent uses wasn't found."; return }
    $proxy = $found[0]
    $name = $proxy.Name.TrimStart('/')
    $before = @($proxy.Config.Cmd)
    if (Test-Both $before) { Write-Host 'Already allowed: the proxy has both rules. Nothing was changed.'; return }
    $labels = $proxy.Config.Labels
    $project = $labels.'com.docker.compose.project'
    if ($project) {
      $service = $labels.'com.docker.compose.service'
      $byHand = "Add these to the $service service's command: yourself, in whatever manages it, then restart it:`n- '$post'`n- '$delete'"
      $files = @($labels.'com.docker.compose.project.config_files' -split ',')
      $compose = @('compose', '-p', $project, '--project-directory', $labels.'com.docker.compose.project.working_dir')
      foreach ($f in $files) { $compose += '-f', $f }
      $settings = $labels.'com.docker.compose.project.environment_file'
      if ($settings) { foreach ($f in $settings -split ',') { $compose += '--env-file', $f } }
      foreach ($f in $files) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { Nothing "$f isn't a file on this computer. $byHand"; return }
      }
      docker @compose config $service | Out-Null
      if ($LASTEXITCODE -ne 0) { Nothing "Docker Compose can't read the proxy's compose files (see above)."; return }
      # What Compose makes of the service, with doubled backslashes made single.
      function Get-Effective { ((docker @compose config $service 2>$null) -join "`n").Replace('\\', '\') }
      # Only what the files don't already have.
      $now = Get-Effective
      $add = @()
      if (-not $now.Contains($post)) { $add += "- '$post'" }
      if (-not $now.Contains($delete)) { $add += "- '$delete'" }
      $file = $null; $backup = $null
      if (-not $add) { Write-Host 'The compose file already has the rules; restarting the proxy with them.' }
      else {
        # A later file's command replaces an earlier one's.
        foreach ($f in $files) { if ((Edit-Compose $f $service $add).Code -ne 2) { $file = $f } }
        if (-not $file) { Nothing "no compose file sets the proxy's command. $byHand"; return }
        $edit = Edit-Compose $file $service $add
        if ($edit.Code -ne 0) { Nothing "the command: in $file isn't a plain list. $byHand"; return }
        $backup = "$file.rigging-backup-$(Get-Date -Format yyyyMMdd-HHmmss)"
        try { Copy-Item -LiteralPath $file -Destination $backup -ErrorAction Stop } catch { Nothing "$file couldn't be backed up."; return }
        try { [IO.File]::WriteAllBytes($file, $bytes.GetBytes($edit.Text)); $written = Test-Both (Get-Effective) } catch { $written = $false }
        if (-not $written) {
          [IO.File]::WriteAllBytes($file, [IO.File]::ReadAllBytes($backup))
          Nothing "editing $file didn't work, so it's as it was. $byHand"; return
        }
        Write-Host "Added the rules to $file. The old one is saved as $backup"
      }
      docker @compose up -d --no-deps $service
      $up = $LASTEXITCODE -eq 0
      if ($up) {
        $up = Test-Up @(docker ps -aq --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$service")[0]
      }
      if (-not $up) {
        if ($backup) {
          [IO.File]::WriteAllBytes($file, [IO.File]::ReadAllBytes($backup))
          docker @compose up -d --no-deps $service
          Write-Host "The proxy didn't start with the new rules, so $file is as it was and the proxy was started from it."
        }
        else { Write-Host "The proxy didn't start. See: docker logs $name" }
        return
      }
    }
    else {
      # A proxy the Add host command made: the same container again, with the two rules added.
      if ($labels.'io.rigging.proxy' -cne '1') { Nothing "$name wasn't made by Docker Compose or by Rigging. Add these to its command yourself:`n$post`n$delete"; return }
      $volume = @($proxy.Mounts | Where-Object { $_.Destination -ceq '/proxy' })[0].Name
      if (-not $volume) { Nothing "$name doesn't keep its socket where Rigging put it."; return }
      $rules = @($before | Where-Object { $_ })
      if (-not ($before -ccontains $post)) { $rules += $post }
      if (-not ($before -ccontains $delete)) { $rules += $delete }
      docker rename $name "$name-before"
      if ($LASTEXITCODE -ne 0) { Nothing "$name couldn't be set aside."; return }
      docker stop "$name-before" | Out-Null
      docker run -d --name $name --restart unless-stopped --user 0:0 --network none --read-only --cap-drop ALL --security-opt no-new-privileges --label io.rigging.proxy=1 -v /var/run/docker.sock:/var/run/docker.sock:ro -v "${volume}:/proxy" $proxy.Config.Image @rules | Out-Null
      if ($LASTEXITCODE -eq 0 -and (Test-Up $name)) { docker rm -f "$name-before" | Out-Null }
      else {
        if (Test-Exists $name) { docker rm -f $name | Out-Null }
        docker rename "$name-before" $name
        docker start $name | Out-Null
        Nothing "the proxy didn't start with the new rules, so the old one is back."
        return
      }
    }
    Write-Host 'Done. In Rigging, press Check again.'
  }
  finally {
    try { [Console]::OutputEncoding = $encoding } catch { }
  }
}
