<#
.SYNOPSIS
  Lists certificates in a Windows certificate store that expire within N days, as JSON.
.EXAMPLE
  .\Get-ExpiringCerts.ps1 -Days 60 -Store Cert:\LocalMachine\My
#>
param(
  [int]$Days = 30,
  [string]$Store = 'Cert:\LocalMachine\My'
)
$cutoff = (Get-Date).AddDays($Days)
$certs = @(Get-ChildItem -Path $Store |
  Where-Object { $_.NotAfter -lt $cutoff } |
  Sort-Object NotAfter |
  ForEach-Object {
    [pscustomobject]@{
      subject    = $_.Subject
      thumbprint = $_.Thumbprint
      not_after  = $_.NotAfter.ToString('o')
      days_left  = [math]::Round(($_.NotAfter - (Get-Date)).TotalDays, 1)
      has_key    = $_.HasPrivateKey
    }
  })
# -InputObject keeps a one-item result a JSON array on Windows PowerShell 5.1
ConvertTo-Json -InputObject $certs
