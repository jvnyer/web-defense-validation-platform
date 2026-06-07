Set-StrictMode -Version Latest

function Initialize-SimOutputFolders {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootOutputPath
    )

    $folders = @(
        $RootOutputPath,
        (Join-Path $RootOutputPath "runs"),
        (Join-Path $RootOutputPath "summaries"),
        (Join-Path $RootOutputPath "validation")
    )

    foreach ($folder in $folders) {
        if (-not (Test-Path $folder)) {
            New-Item -ItemType Directory -Path $folder -Force | Out-Null
        }
    }
}

function Start-RunContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Mode,

        [Parameter(Mandatory = $true)]
        [hashtable]$Config
    )

    $runId = "{0}_{1}" -f $Mode, (Get-Date -Format "yyyyMMdd_HHmmss")

    return [PSCustomObject]@{
        RunId       = $runId
        Mode        = $Mode
        StartTime   = Get-Date
        EndTime     = $null
        BaseUrl     = $Config.BaseUrl
        Operator    = $Config.Operator
        Randomized  = $Config.RandomizeOrder
    }
}

function Stop-RunContext {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$RunContext,

        [Parameter(Mandatory = $true)]
        [object[]]$Results
    )

    $RunContext.EndTime = Get-Date
    $duration = New-TimeSpan -Start $RunContext.StartTime -End $RunContext.EndTime

    Write-Host ""
    Write-Host "Run Complete" -ForegroundColor Cyan
    Write-Host "Run ID       : $($RunContext.RunId)"
    Write-Host "Total Events : $(@($Results).Count)"
    Write-Host "Duration     : $([math]::Round($duration.TotalSeconds, 2)) seconds"
}

function Write-RunLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$RunContext,

        [Parameter(Mandatory = $true)]
        [object[]]$Results,

        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )

    $jsonPath = Join-Path (Join-Path $OutputPath "runs") "$($RunContext.RunId)_run.json"
    $csvPath  = Join-Path (Join-Path $OutputPath "runs") "$($RunContext.RunId)_run.csv"

    $Results | ConvertTo-Json -Depth 6 | Set-Content -Path $jsonPath -Encoding UTF8
    $Results | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

    Write-Host "Run log written:" -ForegroundColor Green
    Write-Host "  $jsonPath"
    Write-Host "  $csvPath"
}

function Write-RunSummary {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$RunContext,

        [Parameter(Mandatory = $true)]
        [object[]]$Results,

        [Parameter(Mandatory = $true)]
        [string]$OutputPath
    )

    $grouped = $Results | Group-Object attack_type | ForEach-Object {
        [PSCustomObject]@{
            run_id      = $RunContext.RunId
            mode        = $RunContext.Mode
            attack_type = $_.Name
            total       = $_.Count
            success     = @($_.Group | Where-Object { $_.request_result -eq "success" }).Count
            errors      = @($_.Group | Where-Object { $_.request_result -eq "error" }).Count
        }
    }

    $summaryPath = Join-Path (Join-Path $OutputPath "summaries") "$($RunContext.RunId)_summary.csv"
    $grouped | Export-Csv -Path $summaryPath -NoTypeInformation -Encoding UTF8

    Write-Host "Summary written:" -ForegroundColor Green
    Write-Host "  $summaryPath"
}

Export-ModuleMember -Function Initialize-SimOutputFolders, Start-RunContext, Stop-RunContext, Write-RunLog, Write-RunSummary