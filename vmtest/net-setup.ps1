# The README's own "Fake services" commands, with another static adapter on the VM standing in for the host-only one.
$ErrorActionPreference = 'Stop'
"port 80 before: $((Get-NetTCPConnection -LocalPort 80 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "$($_.LocalAddress) pid $($_.OwningProcess)" }) -join ', ')"
# The runner image comes with a web server on port 80 of every address.
Get-Service W3SVC -ErrorAction SilentlyContinue | Stop-Service -Force
Get-NetIPInterface -AddressFamily IPv4 | Format-Table InterfaceIndex, InterfaceAlias, Dhcp | Out-String
$if0 = Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.InterfaceAlias -like 'vEthernet*' -and $_.Dhcp -eq 'Disabled' } | Select-Object -First 1
if (-not $if0) {
  # The loopback adapter has a fixed DHCP flag, which persistent addresses refuse. Temporary ones work.
  $if0 = Get-NetIPInterface -AddressFamily IPv4 | Where-Object InterfaceAlias -like 'Loopback*'
  $PSDefaultParameterValues['New-NetIPAddress:PolicyStore'] = 'ActiveStore'
}
"using $($if0.InterfaceAlias)"
New-NetIPAddress -InterfaceIndex $if0.InterfaceIndex -IPAddress 192.168.56.1 -PrefixLength 24 | Out-Null
$readme = Get-Content -Raw tree/README.md
$block = [regex]::Match($readme, '(?s)```powershell\r?\n(\$if = \(Get-NetIPAddress -IPAddress 192\.168\.56\.1\).*?)```').Groups[1].Value
if (-not $block) { throw 'README block not found' }
Invoke-Expression $block | Out-Null
"sinkhole addresses: $((Get-NetIPAddress | Where-Object IPAddress -like '192.0.2.*').Count)"
Get-NetFirewallRule -DisplayName 'malloop*' | Format-Table DisplayName, Enabled, Action | Out-String
# Only the made-up test domain goes to the fake DNS; the runner keeps its own DNS for everything else.
Add-DnsClientNrptRule -Namespace '.malloop-test.example' -NameServers 192.168.56.1
Start-Sleep 5
