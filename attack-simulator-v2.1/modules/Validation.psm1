Set-StrictMode -Version Latest

function Compare-ExpectedVsActual {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$RunContext,

        [Parameter(Mandatory = $true)]
        [object[]]$Results,

        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )

    $validated = foreach ($item in $Results) {
        $actual = $item.actual_detection

        $result = if ([string]::IsNullOrWhiteSpace($item.expected_detection) -and [string]::IsNullOrWhiteSpace($actual)) {
            "unexpected"
        }
        elseif ($item.expected_detection -and $actual -and $item.expected_detection -eq $actual) {
            "pass"
        }
        elseif ($item.expected_detection -and -not $actual) {
            "fail"
        }
        elseif ($item.expected_detection -and $actual -and $item.expected_detection -ne $actual) {
            "partial"
        }
        else {
            "unexpected"
        }

        [PSCustomObject]@{
            run_id             = $item.run_id
            timestamp          = $item.timestamp
            mode               = $item.mode
            stage              = $item.stage
            attack_type        = $item.attack_type
            endpoint           = $item.endpoint
            payload            = $item.payload
            expected_detection = $item.expected_detection
            actual_detection   = $actual
            validation_result  = $result
            response_status    = $item.response_status
            request_result     = $item.request_result
        }
    }

    return @($validated)
}

function Import-AlertValidation {
    param(
        [string]$Path
    )

    if (-not (Test-Path $Path)) {
        Write-Warning "Validation CSV not found"
        return @()
    }

    return Import-Csv $Path
}

function Get-ValidationSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$ValidationResults
    )

    return [PSCustomObject]@{
        Passed     = @($ValidationResults | Where-Object { $_.validation_result -eq "pass" }).Count
	Failed     = @($ValidationResults | Where-Object { $_.validation_result -eq "fail" }).Count
	Partial    = @($ValidationResults | Where-Object { $_.validation_result -eq "partial" }).Count
	Unexpected = @($ValidationResults | Where-Object { $_.validation_result -eq "unexpected" }).Count
	Total      = @($ValidationResults).Count
    }
}

function Export-ValidationReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$RunContext,

        [Parameter(Mandatory = $true)]
        [object[]]$ValidationResults,

        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )

    $jsonPath = Join-Path (Join-Path $OutputPath "validation") "$($RunContext.RunId)_validation.json"
    $csvPath  = Join-Path (Join-Path $OutputPath "validation") "$($RunContext.RunId)_validation.csv"

    $ValidationResults | ConvertTo-Json -Depth 6 | Set-Content -Path $jsonPath -Encoding UTF8
    $ValidationResults | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

    Write-Host "Validation report written:" -ForegroundColor Green
    Write-Host "  $jsonPath"
    Write-Host "  $csvPath"
}

Export-ModuleMember -Function Compare-ExpectedVsActual, Import-AlertValidation, Get-ValidationSummary, Export-ValidationReport