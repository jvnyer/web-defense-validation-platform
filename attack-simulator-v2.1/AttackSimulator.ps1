[CmdletBinding()]
param(
    [ValidateSet("baseline", "burst", "multistage", "slow", "enumeration", "fuzzing")]
    [string]$Mode = "baseline",

    [string]$BaseUrl,

    [switch]$Randomize,

    [switch]$DryRun,

    [switch]$ValidationOnly,

    [switch]$ValidationMode,

    [switch]$AdversarialMode,

    [string]$BasePath = $PSScriptRoot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Copy-Headers {
    param([object]$Headers)

    $copy = @{}

    if ($null -eq $Headers) {
        return $copy
    }

    if ($Headers -is [hashtable]) {
        foreach ($key in $Headers.Keys) {
            $copy[$key] = $Headers[$key]
        }
        return $copy
    }

    foreach ($prop in $Headers.PSObject.Properties) {
        $copy[$prop.Name] = $prop.Value
    }

    return $copy
}

function Get-StepValue {
    param(
        [object]$Step,
        [string]$Name,
        [object]$Default = ""
    )

    $prop = $Step.PSObject.Properties[$Name]

    if ($null -eq $prop -or $null -eq $prop.Value) {
        return $Default
    }

    return $prop.Value
}

try {
    $ModulesPath = Join-Path $BasePath "modules"

    Import-Module (Join-Path $ModulesPath "Config.psm1") -Force
    Import-Module (Join-Path $ModulesPath "Payloads.psm1") -Force
    Import-Module (Join-Path $ModulesPath "Requests.psm1") -Force
    Import-Module (Join-Path $ModulesPath "Logging.psm1") -Force
    Import-Module (Join-Path $ModulesPath "Validation.psm1") -Force
    Import-Module (Join-Path $ModulesPath "Plan.psm1") -Force

    $configRoot = Join-Path $BasePath "config"

    $simConfig    = Get-SimConfig -ConfigPath (Join-Path $configRoot "appsettings.psd1")
    $endpoints    = Get-SimEndpoints -Path (Join-Path $configRoot "endpoints.json")
    $payloads     = Get-SimPayloads -Path (Join-Path $configRoot "payloads.json")
    $expectations = Get-SimExpectations -Path (Join-Path $configRoot "expectations.json")

    if (-not [System.IO.Path]::IsPathRooted($simConfig.OutputPath)) {
        $simConfig.OutputPath = Join-Path $BasePath $simConfig.OutputPath
    }

    if ($BaseUrl) {
        Write-Host "Overriding BaseUrl from CLI: $BaseUrl" -ForegroundColor Yellow
        $simConfig.BaseUrl = $BaseUrl
    }

    if ($Randomize.IsPresent) {
        $simConfig.RandomizeOrder = $true
    }

    $effectiveValidationMode = $false

    if ($simConfig.PSObject.Properties["ValidationMode"]) {
        $effectiveValidationMode = [bool]$simConfig.ValidationMode
    }

    if ($ValidationMode.IsPresent) {
        $effectiveValidationMode = $true
    }

    if ($AdversarialMode.IsPresent) {
        $effectiveValidationMode = $false
    }

    $validationOperator = "drp-validation"
    $adversarialOperator = "adversarial-simulation"

    if ($simConfig.PSObject.Properties["ValidationOperator"]) {
        $validationOperator = $simConfig.ValidationOperator
    }

    if ($simConfig.PSObject.Properties["AdversarialOperator"]) {
        $adversarialOperator = $simConfig.AdversarialOperator
    }

    $operator = if ($effectiveValidationMode) {
        $validationOperator
    } else {
        $adversarialOperator
    }

    $simConfig | Add-Member -NotePropertyName "Operator" -NotePropertyValue $operator -Force
    $simConfig | Add-Member -NotePropertyName "ValidationMode" -NotePropertyValue $effectiveValidationMode -Force

    Initialize-SimOutputFolders -RootOutputPath $simConfig.OutputPath

    $runContext = Start-RunContext -Mode $Mode -Config $simConfig

    Write-Host "==================================================" -ForegroundColor Cyan
    Write-Host "Attack Simulator v2.1" -ForegroundColor Cyan
    Write-Host "Run ID         : $($runContext.RunId)"
    Write-Host "Mode           : $Mode"
    Write-Host "Target         : $($simConfig.BaseUrl)"
    Write-Host "Randomize      : $($simConfig.RandomizeOrder)"
    Write-Host "DryRun         : $($DryRun.IsPresent)"
    Write-Host "ValidationMode : $effectiveValidationMode"
    Write-Host "==================================================" -ForegroundColor Cyan

    $plan = New-AttackPlan `
        -Mode $Mode `
        -Endpoints $endpoints `
        -Payloads $payloads `
        -Expectations $expectations `
        -Config $simConfig

    if ($DryRun) {
        Write-Host "DRY RUN - Attack Plan:" -ForegroundColor Cyan
        $plan | Format-Table -AutoSize
        exit 0
    }

    if ($ValidationOnly.IsPresent) {
        $results = @()
        Write-Host "ValidationOnly specified: no traffic generated." -ForegroundColor Yellow
    }
    else {
        $results = New-Object System.Collections.Generic.List[object]

        foreach ($step in $plan) {
            $stage = Get-StepValue -Step $step -Name "stage"
            $attackType = Get-StepValue -Step $step -Name "attack_type"
            $behaviorType = Get-StepValue -Step $step -Name "behavior_type"
            $endpoint = Get-StepValue -Step $step -Name "endpoint"
            $param = Get-StepValue -Step $step -Name "param"
            $payload = Get-StepValue -Step $step -Name "payload" -Default $null
            $httpMethod = Get-StepValue -Step $step -Name "http_method" -Default "GET"
            $expectedEventDetection = Get-StepValue -Step $step -Name "expected_event_detection"
            $expectedAttackSubtype = Get-StepValue -Step $step -Name "expected_attack_subtype"
            $expectedImpact = Get-StepValue -Step $step -Name "expected_impact"
            $expectedScenarioDetection = Get-StepValue -Step $step -Name "expected_scenario_detection"

            $simHeaders = Copy-Headers -Headers $simConfig.DefaultHeaders

            if ($effectiveValidationMode) {
                $simHeaders["X-Sim-Run-Id"] = $runContext.RunId
                $simHeaders["X-Sim-Mode"] = $Mode
                $simHeaders["X-Sim-Stage"] = $stage
                $simHeaders["X-Sim-Attack-Type"] = $attackType
                $simHeaders["X-Sim-Behavior-Type"] = $behaviorType
                $simHeaders["X-Sim-Expected-Event"] = $expectedEventDetection
                $simHeaders["X-Sim-Expected-Scenario"] = $expectedScenarioDetection
            }

            $params = @{
                RunId                      = $runContext.RunId
                Mode                       = $Mode
                Stage                      = $stage
                BaseUrl                    = $simConfig.BaseUrl
                Path                       = $endpoint
                ParameterName              = $param
                Payload                    = $payload
                AttackType                 = $attackType
                BehaviorType               = $behaviorType
                HttpMethod                 = $httpMethod
                ExpectedEventDetection     = $expectedEventDetection
                ExpectedAttackSubtype      = $expectedAttackSubtype
                ExpectedImpact             = $expectedImpact
                ExpectedScenarioDetection  = $expectedScenarioDetection
                ValidationMode             = $effectiveValidationMode
                TimeoutSec                 = $simConfig.TimeoutSec
                Operator                   = $operator
                Headers                    = $simHeaders
            }

            $result = Invoke-SimRequest @params
            $results.Add($result)

            if ($Mode -eq "slow") {
                Start-Sleep -Seconds (Get-Random -Minimum $simConfig.SlowDelayMin -Maximum ($simConfig.SlowDelayMax + 1))
            }
            else {
                Start-Sleep -Seconds (Get-Random -Minimum $simConfig.DefaultDelayMin -Maximum ($simConfig.DefaultDelayMax + 1))
            }
        }

        $results = $results.ToArray()

        Write-RunLog -RunContext $runContext -Results $results -OutputPath $simConfig.OutputPath
        Write-RunSummary -RunContext $runContext -Results $results -OutputPath $simConfig.OutputPath
    }

    $validation = Compare-ExpectedVsActual `
        -RunContext $runContext `
        -Results $results `
        -OutputPath $simConfig.OutputPath

    Export-ValidationReport `
        -RunContext $runContext `
        -ValidationResults $validation `
        -OutputPath $simConfig.OutputPath

    $summary = Get-ValidationSummary -ValidationResults $validation

    Stop-RunContext -RunContext $runContext -Results $results

    Write-Host ""
    Write-Host "Validation Summary" -ForegroundColor Green
    Write-Host "Passed     : $($summary.Passed)"
    Write-Host "Failed     : $($summary.Failed)"
    Write-Host "Partial    : $($summary.Partial)"
    Write-Host "Unexpected : $($summary.Unexpected)"
    Write-Host "Total      : $($summary.Total)"

    exit 0
}
catch {
    Write-Error "Fatal error in AttackSimulator.ps1: $($_.Exception.Message)"
    exit 1
}