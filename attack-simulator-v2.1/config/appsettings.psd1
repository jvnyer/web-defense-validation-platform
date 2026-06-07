@{
    BaseUrl = "http://0.0.0.0"

    OutputPath = "output"

    RandomizeOrder = $false

    ValidationMode = $true

    ValidationOperator = "drp-validation"
    AdversarialOperator = "adversarial-simulation"

    TimeoutSec = 10

    DefaultDelayMin = 1
    DefaultDelayMax = 2

    SlowDelayMin = 10
    SlowDelayMax = 20

    BurstRequestCount = 10

    DefaultHeaders = @{
        "User-Agent" = "Mozilla/5.0 DRP-ValidationClient/1.0"
        "Accept" = "*/*"
    }
}