#Requires -Version 7.0
<#
.SYNOPSIS
    Build automation for the CAReporter module.
.DESCRIPTION
    Provides Analyze, Test, Build, CI, and Clean tasks. CI runs
    Analyze -> Test -> Build in sequence. Build artifacts land in
    ./build/CAReporter/.
.PARAMETER Task
    The task to run: Analyze | Test | Build | CI | Clean. Default: CI.
.EXAMPLE
    .\build.ps1 -Task Analyze
.EXAMPLE
    .\build.ps1 -Task CI
#>
[CmdletBinding()]
param(
    [ValidateSet('Analyze', 'Test', 'Build', 'CI', 'Clean')]
    [string]$Task = 'CI'
)

$ErrorActionPreference = 'Stop'
$ModuleName = 'CAReporter'
$Root       = $PSScriptRoot
$ModuleDir  = Join-Path $Root $ModuleName
$BuildDir   = Join-Path $Root 'build'
$OutDir     = Join-Path $BuildDir $ModuleName

function Write-Banner {
    param([string]$Text)
    Write-Host ''
    Write-Host "  == $Text ==" -ForegroundColor Cyan
}

function Invoke-Analyze {
    Write-Banner 'Analyze (PSScriptAnalyzer)'
    if (-not (Get-Module -ListAvailable -Name PSScriptAnalyzer)) {
        Write-Host '  Installing PSScriptAnalyzer...' -ForegroundColor DarkCyan
        Install-Module PSScriptAnalyzer -Scope CurrentUser -Force -ErrorAction Stop
    }
    Import-Module PSScriptAnalyzer -ErrorAction Stop

    $settings = Join-Path $Root 'PSScriptAnalyzerSettings.psd1'
    $results  = Invoke-ScriptAnalyzer -Path $ModuleDir -Recurse -Settings $settings

    if ($results) {
        $results | Format-Table -AutoSize | Out-String | Write-Host
        $errors = @($results | Where-Object { $_.Severity -eq 'Error' })
        if ($errors.Count -gt 0) {
            throw "PSScriptAnalyzer found $($errors.Count) error(s)."
        }
        Write-Host "  $($results.Count) warning(s), 0 error(s)." -ForegroundColor Yellow
    }
    else {
        Write-Host '  Clean - no issues found.' -ForegroundColor Green
    }
}

function Invoke-Test {
    Write-Banner 'Test (Pester)'
    if (-not (Get-Module -ListAvailable -Name Pester | Where-Object { $_.Version -ge '5.0.0' })) {
        Write-Host '  Installing Pester 5...' -ForegroundColor DarkCyan
        Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force -ErrorAction Stop
    }
    Import-Module Pester -MinimumVersion 5.0.0 -ErrorAction Stop

    $config = New-PesterConfiguration
    $config.Run.Path        = Join-Path $Root 'Tests'
    $config.Run.Exit        = $true
    $config.Output.Verbosity = 'Detailed'
    $config.TestResult.Enabled = $true
    $config.TestResult.OutputPath = Join-Path $BuildDir 'testResults.xml'

    if (-not (Test-Path $BuildDir)) { New-Item -ItemType Directory -Path $BuildDir -Force | Out-Null }
    Invoke-Pester -Configuration $config
}

function Invoke-Build {
    Write-Banner 'Build'
    if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

    Copy-Item -Path (Join-Path $ModuleDir '*') -Destination $OutDir -Recurse -Force

    $manifest = Join-Path $OutDir "$ModuleName.psd1"
    $null = Test-ModuleManifest -Path $manifest -ErrorAction Stop
    Write-Host "  Artifact: $OutDir" -ForegroundColor Green
}

function Invoke-Clean {
    Write-Banner 'Clean'
    if (Test-Path $BuildDir) {
        Remove-Item $BuildDir -Recurse -Force
        Write-Host '  Removed ./build' -ForegroundColor Green
    }
    else {
        Write-Host '  Nothing to clean.' -ForegroundColor DarkCyan
    }
}

switch ($Task) {
    'Analyze' { Invoke-Analyze }
    'Test'    { Invoke-Test }
    'Build'   { Invoke-Build }
    'Clean'   { Invoke-Clean }
    'CI'      {
        Invoke-Analyze
        Invoke-Test
        Invoke-Build
        Write-Banner 'CI complete'
    }
}
