# The README's own "Fake services" commands, with the loopback adapter standing in for the host-only one.
$ErrorActionPreference = 'Stop'
$lo = (Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'Loopback*').InterfaceIndex
Set-NetIPInterface -InterfaceIndex $lo -AddressFamily IPv4 -Dhcp Disabled
New-NetIPAddress -InterfaceIndex $lo -IPAddress 192.168.56.1 -PrefixLength 24 | Out-Null
$readme = Get-Content -Raw tree/README.md
$block = [regex]::Match($readme, '(?s)```powershell\r?\n(\$if = \(Get-NetIPAddress -IPAddress 192\.168\.56\.1\).*?)```').Groups[1].Value
if (-not $block) { throw 'README block not found' }
Invoke-Expression $block | Out-Null
"sinkhole addresses: $((Get-NetIPAddress | Where-Object IPAddress -like '192.0.2.*').Count)"
Get-NetFirewallRule -DisplayName 'malloop*' | Format-Table DisplayName, Enabled, Action | Out-String
# Only the made-up test domain goes to the fake DNS; the runner keeps its own DNS for everything else.
Add-DnsClientNrptRule -Namespace '.malloop-test.example' -NameServers 192.168.56.1
Start-Sleep 5
