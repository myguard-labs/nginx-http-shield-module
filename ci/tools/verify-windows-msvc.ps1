# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/verify-windows-msvc.ps1 -- check the static MSVC build in the current
# directory, an nginx source tree: the module is registered, a good directive is
# accepted, an unknown one refused, a benign request passes and an SQL injection
# is blocked.
#
# Env: TEST_BASE_PORT. Fails with an exception. windows-build.yml calls it.
$ErrorActionPreference = 'Stop'
if (-not (Test-Path objs\nginx.exe)) { throw 'nginx.exe missing' }
if (-not (Test-Path objs\addon\src\ngx_http_shield_module.obj)) { throw 'module object missing' }
if ((Get-Content objs\ngx_modules.c -Raw) -notmatch 'ngx_http_shield_module') {
  throw 'module absent from static module table'
}
New-Item -ItemType Directory -Force -Path conf, logs, temp, html | Out-Null
'ok' | Set-Content -Encoding ascii html/index.html

function Write-Conf([string]$directive) {
  @('events { worker_connections 64; }', 'http {', ' server {',
    "  listen 127.0.0.1:$env:TEST_BASE_PORT;", '  location / {',
    "   $directive", '  }', ' }', '}') |
    Set-Content -Encoding ascii conf/nginx.conf
}
function Test-Config {
  $old = $ErrorActionPreference
  $ErrorActionPreference = 'Continue'
  try {
    & .\objs\nginx.exe -p . -c conf/nginx.conf -t 2>&1 | Out-String | Write-Host
    return $LASTEXITCODE
  } finally { $ErrorActionPreference = $old }
}
Write-Conf 'shield_NOT_A_DIRECTIVE on;'
if ((Test-Config) -eq 0) { throw 'bogus directive accepted' }
Write-Conf 'shield block; root html;'
if ((Test-Config) -ne 0) { throw 'valid shield directive rejected' }

$url = "http://127.0.0.1:$env:TEST_BASE_PORT/"
$nginx = Start-Process -FilePath .\objs\nginx.exe `
  -ArgumentList '-p', '.', '-c', 'conf/nginx.conf' -PassThru
try {
  $client = [System.Net.Http.HttpClient]::new()
  $ready = $false
  foreach ($attempt in 1..30) {
    try {
      if ([int]$client.GetAsync($url).Result.StatusCode -eq 200) { $ready = $true; break }
    } catch {}
    Start-Sleep -Milliseconds 200
  }
  if (-not $ready) { throw 'nginx did not become ready' }
  $status = [int]$client.GetAsync("$url`?q=%27%20or%201%3D1--").Result.StatusCode
  if ($status -ne 403) { throw "attack request returned $status, want 403" }
} finally {
  & .\objs\nginx.exe -p . -c conf/nginx.conf -s stop
  $nginx.WaitForExit(5000) | Out-Null
}
