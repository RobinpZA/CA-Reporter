@{
    # PSScriptAnalyzer settings for CAReporter.
    # Run via: .\build.ps1 -Task Analyze
    Severity = @('Error', 'Warning')

    ExcludeRules = @(
        # Manifest uses explicit FunctionsToExport arrays; wildcard rule is noise here.
        'PSUseToExportFieldsInManifest'

        # The GUI server and report generators legitimately build large HTML/JS
        # strings and use Write-Host-style banners; these rules fight that pattern.
        'PSAvoidUsingWriteHost'

        # The module deliberately aligns hash-table assignments and backtick line
        # continuations (the workspace house style). PSUseConsistentIndentation
        # cannot reconcile that and would emit hundreds of false positives.
        'PSUseConsistentIndentation'

        # Argument-completer / event scriptblocks must declare the full parameter
        # signature even though they don't use every parameter.
        'PSReviewUnusedParameter'

        # Format-GrantControls / Format-SessionControls describe a set of controls;
        # the plural is intentional and part of the public-facing vocabulary.
        'PSUseSingularNouns'
    )

    Rules = @{
        PSPlaceOpenBrace = @{
            Enable     = $true
            OnSameLine = $true
        }
    }
}
