# Hashes the lab env passwords into internal_users.yml LOCALLY (never commit the result).
# Requires WAZUH_INDEXER_PASSWORD and WAZUH_DASHBOARD_PASSWORD set in this session.
$ErrorActionPreference = "Stop"
if (-not $env:WAZUH_INDEXER_PASSWORD -or -not $env:WAZUH_DASHBOARD_PASSWORD) { throw "Set WAZUH_INDEXER_PASSWORD and WAZUH_DASHBOARD_PASSWORD first" }
function Get-Hash($pw) {
  $h = docker run --rm --entrypoint /usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh wazuh/wazuh-indexer:4.9.2 -p $pw
  return ($h | Select-Object -Last 1).Trim()
}
$adminHash = Get-Hash $env:WAZUH_INDEXER_PASSWORD
$kibanaHash = Get-Hash $env:WAZUH_DASHBOARD_PASSWORD
$path = "config/wazuh_indexer/internal_users.yml"
$text = Get-Content $path -Raw
$text = $text -replace '(?ms)(^admin:\s*\n\s*hash:\s*")[^"]+(")', "`$1$adminHash`$2"
$text = $text -replace '(?ms)(^kibanaserver:\s*\n\s*hash:\s*")[^"]+(")', "`$1$kibanaHash`$2"
Set-Content $path $text -NoNewline
Write-Host "internal_users.yml updated locally. Do not commit it."
