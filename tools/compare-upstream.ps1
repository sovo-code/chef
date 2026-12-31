# Compare actual step acceptance with a local or upstream Categories.json.
param(
    [string]$Chef = (Join-Path $PSScriptRoot '../target/release/chef.exe'),
    [string]$Categories,
    [string]$Output = (Join-Path $PSScriptRoot '../cyberchef-coverage.csv')
)
$ErrorActionPreference = 'Stop'
if ($Categories) {
    $catalog = Get-Content -Raw -LiteralPath $Categories | ConvertFrom-Json
} else {
    $catalog = Invoke-RestMethod -NoProxy -Uri 'https://raw.githubusercontent.com/gchq/CyberChef/master/src/core/config/Categories.json'
}
$names = [ordered]@{}
foreach ($group in $catalog) {
    foreach ($op in $group.ops) {
        if (!$names.Contains($op)) { $names[$op] = @() }
        $names[$op] += $group.name
    }
}
if ($names.Count -eq 0) { throw 'Empty upstream catalog' }
$steps = @($names.Keys | ForEach-Object { @{op=$_} })
$file = New-TemporaryFile
try {
    ConvertTo-Json -InputObject $steps -Compress | Set-Content -LiteralPath $file.FullName -Encoding utf8NoBOM
    $audit = & $Chef audit $file.FullName --max-steps $steps.Count --json | ConvertFrom-Json
    if (!$audit.ok) { throw 'Cannot audit upstream names' }
} finally { Remove-Item -LiteralPath $file.FullName }
$issues = @{}
foreach ($issue in $audit.issues) { $issues[$issue.operation] = $issue.code }
$rows = foreach ($name in $names.Keys) {
    $entry = $null
    $defaults = [ordered]@{}
    $status = $issues[$name]
    if (!$status) {
        $entry = & $Chef describe $name --json | ConvertFrom-Json
        if (!$entry.ok) { throw "Cannot describe $name" }
        foreach ($key in $entry.arg_order) {
            $field = $entry.args.$key
            if ($field.PSObject.Properties['default']) {
                $defaults[$key] = $field.default
            }
        }
        $status = 'DEFAULT_COMPILES'
    }
    [pscustomobject]@{
        upstream=$name
        categories=($names[$name] -join ' | ')
        status=$status
        local=$entry.name
        local_arg_order=($entry.arg_order -join ' | ')
        cli=$entry.cli
        local_defaults=if ($entry) { ConvertTo-Json -InputObject $defaults -Depth 32 -Compress }
    }
}
$rows | Export-Csv -LiteralPath $Output -Encoding utf8BOM
$rows | Group-Object status | Select-Object Name,Count

