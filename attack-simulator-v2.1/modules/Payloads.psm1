Set-StrictMode -Version Latest

function Get-PayloadSet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object]$Payloads,

        [Parameter(Mandatory = $true)]
        [ValidateSet(
            "sqli",
            "xss",
            "traversal",
            "lfi",
            "rce",
            "shell_injection",
            "cmdi",
            "ssrf",
            "open_redirect",
            "crlf",
            "header_injection",
            "method_tampering",
            "sensitive_file"
        )]
        [string]$AttackType
    )

    $payloadSet = $Payloads.$AttackType
    if (-not $payloadSet) {
        throw "No payload set found for attack type: $AttackType"
    }

    return @($payloadSet)
}

function Get-RandomPayload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$PayloadSet
    )

    return ($PayloadSet | Get-Random)
}

function Get-OrderedOrRandomizedList {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Items,

        [Parameter(Mandatory = $false)]
        [bool]$Randomize = $false
    )

    if ($Randomize) {
        return @($Items | Get-Random -Count $Items.Count)
    }

    return $Items
}
 
function Select-WeightedPayload {
    param(
        [object[]]$PayloadSet
    )

    # simple weighting: earlier payloads more likely
    $weighted = @()

    for ($i=0; $i -lt $PayloadSet.Count; $i++) {
        $weight = ($PayloadSet.Count - $i)

        for ($j=0; $j -lt $weight; $j++) {
            $weighted += $PayloadSet[$i]
        }
    }

    return $weighted | Get-Random
}

function Get-ExpectationForAttack {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Expectations,

        [Parameter(Mandatory = $true)]
        [string]$AttackType,

        [Parameter(Mandatory = $true)]
        [string]$Mode
    )

    $match = $Expectations | Where-Object {
        $_.attack_type -eq $AttackType -and $_.mode -eq $Mode
    } | Select-Object -First 1

    return $match
}

Export-ModuleMember -Function Get-PayloadSet, Get-RandomPayload, Get-OrderedOrRandomizedList, Select-WeightedPayload, Get-ExpectationForAttack