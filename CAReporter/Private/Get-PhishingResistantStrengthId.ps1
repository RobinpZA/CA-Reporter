function Get-PhishingResistantStrengthId {
    <#
    .SYNOPSIS
        Returns the set of authentication-strength policy IDs that are phishing-resistant.
    .DESCRIPTION
        Fetches all authentication-strength policies from Microsoft Graph once and
        classifies each as phishing-resistant when every combination it allows uses
        exclusively phishing-resistant methods (fido2, windowsHelloForBusiness,
        x509CertificateMultiFactor).

        The result is cached at module scope (`$script:PhishingResistantStrengthIds`)
        so repeated callers — notably comprehensive mode, which evaluates many
        scenarios in one run — incur only a single Graph round-trip instead of one
        per call.

        Note: Passwordless MFA (built-in GUID ...0003) is NOT classified here because
        its allowedCombinations include Authenticator passwordless, which is not
        phishing-resistant.
    .PARAMETER Force
        Bypass the module-scope cache and re-fetch from Graph.
    .OUTPUTS
        [System.Collections.Generic.HashSet[string]] of phishing-resistant strength IDs
        (case-insensitive).
    .EXAMPLE
        $ids = Get-PhishingResistantStrengthId
    #>
    [CmdletBinding()]
    [OutputType([System.Collections.Generic.HashSet[string]])]
    param(
        [switch]$Force
    )

    if (-not $Force -and $script:PhishingResistantStrengthIds) {
        return $script:PhishingResistantStrengthIds
    }

    $strengthIds = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )

    try {
        $asUri = "https://graph.microsoft.com/v1.0/policies/authenticationStrengthPolicies?`$select=id,displayName,allowedCombinations"
        $asResp = Invoke-MgGraphRequest -Method GET -Uri $asUri -ErrorAction Stop
        foreach ($as in $asResp.value) {
            if ($as.allowedCombinations -and $as.allowedCombinations.Count -gt 0) {
                $nonPhish = @($as.allowedCombinations | Where-Object { -not $script:PhishingResistantMethods.Contains($_) })
                if ($nonPhish.Count -eq 0) {
                    $strengthIds.Add($as.id) | Out-Null
                    Write-Verbose "[CAReporter]   Phishing-resistant auth strength detected: '$($as.displayName)' ($($as.id))"
                }
            }
        }
        Write-Verbose "[CAReporter] Auth strengths: $($asResp.value.Count) total, $($strengthIds.Count) classified as phishing-resistant"
    }
    catch {
        Write-Verbose "[CAReporter] Could not fetch auth strength policies — falling back to built-in GUID: $_"
        # Fallback: Microsoft's built-in 'Phishing-resistant MFA' auth strength
        $strengthIds.Add('00000000-0000-0000-0000-000000000004') | Out-Null
    }

    $script:PhishingResistantStrengthIds = $strengthIds
    $strengthIds
}
