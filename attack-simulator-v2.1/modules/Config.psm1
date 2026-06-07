Set-StrictMode -Version Latest

function Get-SimConfig {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath
    )

    if (-not (Test-Path $ConfigPath)) {
        throw "Config file not found: $ConfigPath"
    }

    $config = Import-PowerShellDataFile -Path $ConfigPath

    if (-not $config.BaseUrl) {
        throw "BaseUrl missing in config."
    }

    if (-not $config.OutputPath) {
        throw "OutputPath missing in config."
    }

    return $config
}

function Get-SimEndpoints {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path $Path)) {
        throw "Endpoints file not found: $Path"
    }

    return (Get-Content -Path $Path -Raw | ConvertFrom-Json)
}

function Get-SimPayloads {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path $Path)) {
        throw "Payloads file not found: $Path"
    }

    return (Get-Content -Path $Path -Raw | ConvertFrom-Json)
}

function Get-SimExpectations {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path $Path)) {
        throw "Expectations file not found: $Path"
    }

    return (Get-Content -Path $Path -Raw | ConvertFrom-Json)
}

Export-ModuleMember -Function Get-SimConfig, Get-SimEndpoints, Get-SimPayloads, Get-SimExpectations