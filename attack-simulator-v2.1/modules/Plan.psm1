Set-StrictMode -Version Latest

function New-AttackPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Mode,

        [Parameter(Mandatory = $true)]
        [object[]]$Endpoints,

        [Parameter(Mandatory = $true)]
        [object]$Payloads,

        [Parameter(Mandatory = $false)]
        [object[]]$Expectations,

        [Parameter(Mandatory = $true)]
        [hashtable]$Config
    )

    $plan = New-Object System.Collections.Generic.List[object]

    function Get-PrimaryEndpoint {
        param([object[]]$Endpoints)

        $endpoint = $Endpoints | Where-Object { $_.name -eq "search" } | Select-Object -First 1
        if (-not $endpoint) { $endpoint = $Endpoints | Select-Object -First 1 }
        return $endpoint
    }

    function Get-PlanPayload {
        param(
            [object]$Payloads,
            [string]$PayloadType,
            [hashtable]$Config
        )

        $payloadSet = Get-PayloadSet -Payloads $Payloads -AttackType $PayloadType

        if ($Config.RandomizeOrder) {
            return Select-WeightedPayload -PayloadSet $payloadSet
        }

        return $payloadSet[0]
    }

    function Add-PlanStep {
        param(
            [string]$Stage,
            [string]$AttackType,
            [string]$PayloadType,
            [string]$BehaviorType,
            [object]$Endpoint,
            [string]$Param,
            [string]$Payload,
            [string]$HttpMethod,
            [string]$ExpectedEventDetection,
            [string]$ExpectedAttackSubtype,
            [string]$ExpectedImpact,
            [string]$ExpectedScenarioDetection
        )

        $plan.Add([PSCustomObject]@{
            stage                         = $Stage
            attack_type                   = $AttackType
            payload_type                  = $PayloadType
            behavior_type                 = $BehaviorType
            endpoint                      = $Endpoint.path
            param                         = $Param
            payload                       = $Payload
            http_method                   = $HttpMethod
            expected_event_detection      = $ExpectedEventDetection
            expected_attack_subtype       = $ExpectedAttackSubtype
            expected_impact               = $ExpectedImpact
            expected_scenario_detection   = $ExpectedScenarioDetection
        })
    }

    switch ($Mode) {
        "baseline" {
            $attackTypes = @(
                @{ attack_type = "sqli";             payload_type = "sqli";             param = "id";       expected = "SQLi Event Handler Detected";                         subtype = "boolean_or_union";              impact = "data_access_possible";                 method = "GET" }
                @{ attack_type = "xss";              payload_type = "xss";              param = "q";        expected = "XSS Event Handler Detected";                          subtype = "script_event_handler";          impact = "client_side_execution_possible";       method = "GET" }
                @{ attack_type = "traversal";        payload_type = "traversal";        param = "file";     expected = "Path Traversal Event Handler Detected";               subtype = "path_escape";                   impact = "unauthorized_path_access";             method = "GET" }
                @{ attack_type = "lfi";              payload_type = "lfi";              param = "file";     expected = "LFI Event Handler Detected";                          subtype = "local_file_read";               impact = "sensitive_file_disclosure";            method = "GET" }
                @{ attack_type = "cmdi";             payload_type = "cmdi";             param = "cmd";      expected = "Command Injection Event Handler Detected";            subtype = "command_separator";             impact = "command_execution_possible";           method = "GET" }
                @{ attack_type = "cmdi";             payload_type = "shell_injection";  param = "cmd";      expected = "Shell Injection Event Handler Detected";              subtype = "shell_injection";               impact = "rce_possible";                         method = "GET" }
                @{ attack_type = "rce";              payload_type = "rce";              param = "exec";     expected = "RCE Event Handler Detected";                          subtype = "execution_wrapper";             impact = "remote_code_execution_possible";       method = "GET" }
                @{ attack_type = "ssrf";             payload_type = "ssrf";             param = "url";      expected = "SSRF Event Handler Detected";                         subtype = "internal_resource_access";      impact = "internal_service_exposure";            method = "GET" }
                @{ attack_type = "open_redirect";    payload_type = "open_redirect";    param = "redirect"; expected = "Open Redirect Event Handler Detected";                subtype = "external_redirect";             impact = "phishing_or_redirect_abuse";           method = "GET" }
                @{ attack_type = "header_injection"; payload_type = "crlf";             param = "header";   expected = "CRLF Injection Event Handler Detected";               subtype = "crlf";                          impact = "response_splitting_possible";          method = "GET" }
                @{ attack_type = "header_injection"; payload_type = "header_injection"; param = "header";   expected = "Header Injection Event Handler Detected";             subtype = "header_manipulation";           impact = "header_manipulation_possible";         method = "GET" }
                @{ attack_type = "sensitive_file";   payload_type = "sensitive_file";   param = "file";     expected = "Sensitive File Access Event Handler Detected";        subtype = "sensitive_artifact_access";     impact = "secret_disclosure_possible";           method = "GET" }
                @{ attack_type = "method_tampering"; payload_type = "method_tampering"; param = "";         expected = "HTTP Method Tampering Event Handler Detected";        subtype = "dangerous_http_method";         impact = "method_abuse_possible";                method = "TRACE" }
            )

            $endpoint = Get-PrimaryEndpoint -Endpoints $Endpoints

            foreach ($step in $attackTypes) {
                $payload = Get-PlanPayload -Payloads $Payloads -PayloadType $step.payload_type -Config $Config

                Add-PlanStep `
                    -Stage "baseline" `
                    -AttackType $step.attack_type `
                    -PayloadType $step.payload_type `
                    -BehaviorType "baseline" `
                    -Endpoint $endpoint `
                    -Param $step.param `
                    -Payload $payload `
                    -HttpMethod $step.method `
                    -ExpectedEventDetection $step.expected `
                    -ExpectedAttackSubtype $step.subtype `
                    -ExpectedImpact $step.impact `
                    -ExpectedScenarioDetection ""
            }
        }

        "multistage" {
            $sequence = @(
                @{ attack_type = "sqli";        payload_type = "sqli";             param = "id";   expected = "SQLi Event Handler Detected";              subtype = "boolean_or_union";          impact = "data_access_possible" }
                @{ attack_type = "xss";         payload_type = "xss";              param = "q";    expected = "XSS Event Handler Detected";               subtype = "script_event_handler";      impact = "client_side_execution_possible" }
                @{ attack_type = "lfi";         payload_type = "lfi";              param = "file"; expected = "LFI Event Handler Detected";               subtype = "local_file_read";           impact = "sensitive_file_disclosure" }
                @{ attack_type = "cmdi";        payload_type = "cmdi";             param = "cmd";  expected = "Command Injection Event Handler Detected"; subtype = "command_separator";         impact = "command_execution_possible" }
                @{ attack_type = "cmdi";        payload_type = "shell_injection";  param = "cmd";  expected = "Shell Injection Event Handler Detected";   subtype = "shell_injection";           impact = "rce_possible" }
                @{ attack_type = "rce";         payload_type = "rce";              param = "exec"; expected = "RCE Event Handler Detected";               subtype = "execution_wrapper";         impact = "remote_code_execution_possible" }
                @{ attack_type = "traversal";   payload_type = "traversal";        param = "file"; expected = "Path Traversal Event Handler Detected";    subtype = "path_escape";               impact = "unauthorized_path_access" }
            )

            $endpoint = Get-PrimaryEndpoint -Endpoints $Endpoints

            foreach ($step in $sequence) {
                $payload = Get-PlanPayload -Payloads $Payloads -PayloadType $step.payload_type -Config $Config

                Add-PlanStep `
                    -Stage "multistage" `
                    -AttackType $step.attack_type `
                    -PayloadType $step.payload_type `
                    -BehaviorType "multistage" `
                    -Endpoint $endpoint `
                    -Param $step.param `
                    -Payload $payload `
                    -HttpMethod "GET" `
                    -ExpectedEventDetection $step.expected `
                    -ExpectedAttackSubtype $step.subtype `
                    -ExpectedImpact $step.impact `
                    -ExpectedScenarioDetection "Multi-Attack Behavior;Multi-Stage Attack"
            }
        }

        "burst" {
            $endpoint = Get-PrimaryEndpoint -Endpoints $Endpoints
            $payloadSet = Get-PayloadSet -Payloads $Payloads -AttackType "sqli"

            for ($i = 1; $i -le $Config.BurstRequestCount; $i++) {
                $payload = if ($Config.RandomizeOrder) {
                    Select-WeightedPayload -PayloadSet $payloadSet
                } else {
                    $payloadSet[0]
                }

                Add-PlanStep `
                    -Stage "burst" `
                    -AttackType "sqli" `
                    -PayloadType "sqli" `
                    -BehaviorType "burst" `
                    -Endpoint $endpoint `
                    -Param "id" `
                    -Payload $payload `
                    -HttpMethod "GET" `
                    -ExpectedEventDetection "SQLi Event Handler Detected" `
                    -ExpectedAttackSubtype "boolean_or_union" `
                    -ExpectedImpact "data_access_possible" `
                    -ExpectedScenarioDetection "SQLi Flood;High Volume Attack from Single IP"
            }
        }

        "slow" {
            $sequence = @(
                @{ attack_type = "sqli";      payload_type = "sqli";      param = "id";   expected = "SQLi Event Handler Detected";           subtype = "boolean_or_union";      impact = "data_access_possible" }
                @{ attack_type = "xss";       payload_type = "xss";       param = "q";    expected = "XSS Event Handler Detected";            subtype = "script_event_handler";  impact = "client_side_execution_possible" }
                @{ attack_type = "traversal"; payload_type = "traversal"; param = "file"; expected = "Path Traversal Event Handler Detected"; subtype = "path_escape";           impact = "unauthorized_path_access" }
                @{ attack_type = "cmdi";      payload_type = "cmdi";      param = "cmd";  expected = "Command Injection Event Handler Detected"; subtype = "command_separator"; impact = "command_execution_possible" }
            )

            $endpoint = Get-PrimaryEndpoint -Endpoints $Endpoints

            foreach ($step in $sequence) {
                $payload = Get-PlanPayload -Payloads $Payloads -PayloadType $step.payload_type -Config $Config

                Add-PlanStep `
                    -Stage "slow" `
                    -AttackType $step.attack_type `
                    -PayloadType $step.payload_type `
                    -BehaviorType "slow" `
                    -Endpoint $endpoint `
                    -Param $step.param `
                    -Payload $payload `
                    -HttpMethod "GET" `
                    -ExpectedEventDetection $step.expected `
                    -ExpectedAttackSubtype $step.subtype `
                    -ExpectedImpact $step.impact `
                    -ExpectedScenarioDetection ""
            }
        }

        "enumeration" {
            foreach ($endpoint in $Endpoints) {
                $plan.Add([PSCustomObject]@{
                    stage                         = "enumeration"
                    attack_type                   = "enumeration"
                    payload_type                  = "enumeration"
                    behavior_type                 = "enumeration"
                    endpoint                      = $endpoint.path
                    param                         = ""
                    payload                       = $null
                    http_method                   = "GET"
                    expected_event_detection      = ""
                    expected_attack_subtype       = ""
                    expected_impact               = ""
                    expected_scenario_detection   = "Reconnaissance Activity"
                })
            }
        }

        "fuzzing" {
            $endpoint = Get-PrimaryEndpoint -Endpoints $Endpoints

            $fuzzSet = @(
                @{ attack_type = "benign";    payload_type = "benign";    payload = "1";                 expected = "";                                subtype = "";                     impact = "" }
                @{ attack_type = "benign";    payload_type = "benign";    payload = "2";                 expected = "";                                subtype = "";                     impact = "" }
                @{ attack_type = "benign";    payload_type = "benign";    payload = "3";                 expected = "";                                subtype = "";                     impact = "" }
                @{ attack_type = "sqli";      payload_type = "sqli";      payload = "' OR 1=1 --";       expected = "SQLi Event Handler Detected";     subtype = "boolean_or_union";     impact = "data_access_possible" }
                @{ attack_type = "xss";       payload_type = "xss";       payload = "<script>alert(1)</script>"; expected = "XSS Event Handler Detected"; subtype = "script_event_handler"; impact = "client_side_execution_possible" }
                @{ attack_type = "traversal"; payload_type = "traversal"; payload = "../";               expected = "Path Traversal Event Handler Detected"; subtype = "path_escape"; impact = "unauthorized_path_access" }
            )

            foreach ($item in $fuzzSet) {
                $plan.Add([PSCustomObject]@{
                    stage                         = "fuzzing"
                    attack_type                   = $item.attack_type
                    payload_type                  = $item.payload_type
                    behavior_type                 = "fuzzing"
                    endpoint                      = $endpoint.path
                    param                         = "id"
                    payload                       = $item.payload
                    http_method                   = "GET"
                    expected_event_detection      = $item.expected
                    expected_attack_subtype       = $item.subtype
                    expected_impact               = $item.impact
                    expected_scenario_detection   = "Parameter Fuzzing Activity"
                })
            }
        }

        default {
            throw "Unsupported mode: $Mode"
        }
    }

    return $plan.ToArray()
}

Export-ModuleMember -Function New-AttackPlan