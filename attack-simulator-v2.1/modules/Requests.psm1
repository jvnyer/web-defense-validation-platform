Set-StrictMode -Version Latest

function ConvertTo-EncodedPayload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Payload
    )

    return [System.Uri]::EscapeDataString($Payload)
}

function New-SimUri {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$BaseUrl,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [string]$ParameterName,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]$Payload
    )

    $base = $BaseUrl.TrimEnd("/")
    $normalizedPath = if ($Path.StartsWith("/")) { $Path } else { "/$Path" }

    if ($ParameterName -and $null -ne $Payload) {
        $encodedPayload = ConvertTo-EncodedPayload -Payload $Payload
        return "$base$normalizedPath`?$ParameterName=$encodedPayload"
    }

    return "$base$normalizedPath"
}

function Get-HeaderValue {
    param(
        [hashtable]$Headers,
        [string]$Name
    )

    if ($null -eq $Headers) {
        return ""
    }

    if ($Headers.ContainsKey($Name)) {
        return $Headers[$Name]
    }

    return ""
}

function Invoke-SimRequest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$RunId,

        [Parameter(Mandatory = $true)]
        [string]$Mode,

        [Parameter(Mandatory = $true)]
        [string]$Stage,

        [Parameter(Mandatory = $true)]
        [string]$BaseUrl,

        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $false)]
        [string]$ParameterName,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [string]$Payload,

        [Parameter(Mandatory = $true)]
        [string]$AttackType,

        [Parameter(Mandatory = $false)]
        [string]$BehaviorType = "",

        [Parameter(Mandatory = $false)]
        [string]$HttpMethod = "GET",

        [Parameter(Mandatory = $false)]
        [string]$ExpectedEventDetection = "",

        [Parameter(Mandatory = $false)]
        [string]$ExpectedAttackSubtype = "",

        [Parameter(Mandatory = $false)]
        [string]$ExpectedImpact = "",

        [Parameter(Mandatory = $false)]
        [string]$ExpectedScenarioDetection = "",

        [Parameter(Mandatory = $false)]
        [bool]$ValidationMode = $false,

        [Parameter(Mandatory = $false)]
        [int]$TimeoutSec = 10,

        [Parameter(Mandatory = $false)]
        [string]$Operator = "drp-validation",

        [Parameter(Mandatory = $false)]
        [hashtable]$Headers = @{}
    )

    $timestamp = (Get-Date).ToString("o")
    $uri = New-SimUri -BaseUrl $BaseUrl -Path $Path -ParameterName $ParameterName -Payload $Payload

    $simRunId = Get-HeaderValue -Headers $Headers -Name "X-Sim-Run-Id"
    $simMode = Get-HeaderValue -Headers $Headers -Name "X-Sim-Mode"
    $simStage = Get-HeaderValue -Headers $Headers -Name "X-Sim-Stage"
    $simAttackType = Get-HeaderValue -Headers $Headers -Name "X-Sim-Attack-Type"
    $simBehaviorType = Get-HeaderValue -Headers $Headers -Name "X-Sim-Behavior-Type"

    try {
        $response = Invoke-WebRequest `
            -Uri $uri `
            -Method $HttpMethod `
            -TimeoutSec $TimeoutSec `
            -Headers $Headers

        $statusCode = [int]$response.StatusCode
        $result = "success"
        $errorMessage = $null
        $responseLength = if ($response.Content) { $response.Content.Length } else { 0 }
    }
    catch {
        $statusCode = $null
        $result = "error"
        $errorMessage = $_.Exception.Message
        $responseLength = 0

        if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
            $statusCode = [int]$_.Exception.Response.StatusCode
        }
    }

    return [PSCustomObject]@{
        run_id                      = $RunId
        timestamp                   = $timestamp
        mode                        = $Mode
        stage                       = $Stage
        attack_type                 = $AttackType
        behavior_type               = $BehaviorType
        endpoint                    = $Path
        http_method                 = $HttpMethod
        parameter_name              = $ParameterName
        payload                     = $Payload
        uri                         = $uri

        validation_mode             = $ValidationMode
        sim_run_id                  = $simRunId
        sim_mode                    = $simMode
        sim_stage                   = $simStage
        sim_attack_type             = $simAttackType
        sim_behavior_type           = $simBehaviorType

        expected_event_detection    = $ExpectedEventDetection
        expected_attack_subtype     = $ExpectedAttackSubtype
        expected_impact             = $ExpectedImpact
        expected_scenario_detection = $ExpectedScenarioDetection

        expected_detection          = $ExpectedEventDetection
        expected_category           = if ($ExpectedEventDetection) { "single-event" } else { "scenario" }

        response_status             = $statusCode
        response_length             = $responseLength
        request_result              = $result
        error_message               = $errorMessage
        actual_detection            = $null
        validation_result           = $null

        operator                    = $Operator
    }
}

Export-ModuleMember -Function ConvertTo-EncodedPayload, New-SimUri, Invoke-SimRequest