function Get-RetryAfterSeconds {
    <#
    .SYNOPSIS
        Extracts the Graph throttling back-off delay from a failed request.
    .DESCRIPTION
        Inspects an error record from a throttled Invoke-MgGraphRequest call and
        returns the number of seconds to wait before retrying. Prefers the server's
        Retry-After response header; falls back to a supplied default when the header
        is absent or unparseable.

        Retry-After may be expressed either as a delta-seconds integer or as an
        HTTP-date; both forms are handled.
    .PARAMETER ErrorRecord
        The ErrorRecord caught from a throttled Graph request.
    .PARAMETER DefaultSeconds
        Seconds to wait when no usable Retry-After value is present. Default: 30.
    .OUTPUTS
        [int] seconds to wait.
    .EXAMPLE
        $wait = Get-RetryAfterSeconds -ErrorRecord $_ -DefaultSeconds 30
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param(
        [Parameter(Mandatory)]
        $ErrorRecord,

        [int]$DefaultSeconds = 30
    )

    $headerValue = $null

    # The response object surfaces differently across SDK / HttpClient versions;
    # probe the common shapes for a Retry-After header.
    try {
        $response = $ErrorRecord.Exception.Response
        if ($response) {
            if ($response.Headers -and $response.Headers.RetryAfter) {
                $ra = $response.Headers.RetryAfter
                if ($ra.Delta -and $ra.Delta.TotalSeconds -gt 0) {
                    return [int][math]::Ceiling($ra.Delta.TotalSeconds)
                }
                if ($ra.Date) {
                    $delta = ($ra.Date.UtcDateTime - [datetime]::UtcNow).TotalSeconds
                    if ($delta -gt 0) { return [int][math]::Ceiling($delta) }
                }
            }
            # Dictionary-style headers (e.g. when surfaced as a hashtable)
            if (-not $headerValue -and $response.Headers) {
                try { $headerValue = $response.Headers['Retry-After'] } catch { }
            }
        }
    }
    catch { }

    if ($headerValue) {
        $seconds = 0
        if ([int]::TryParse(([string]$headerValue), [ref]$seconds) -and $seconds -gt 0) {
            return $seconds
        }
        $dt = [datetime]::MinValue
        if ([datetime]::TryParse(([string]$headerValue), [ref]$dt)) {
            $delta = ($dt.ToUniversalTime() - [datetime]::UtcNow).TotalSeconds
            if ($delta -gt 0) { return [int][math]::Ceiling($delta) }
        }
    }

    $DefaultSeconds
}
