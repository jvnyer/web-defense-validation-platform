$target = "http://192.168.56.105/"

Write-Host "TARGET DEBUG: $target" -ForegroundColor Cyan

$url = $target + "?input=" + $encoded

Write-Host "Testing URL: $url"

Invoke-WebRequest -Uri $url -TimeoutSec 5