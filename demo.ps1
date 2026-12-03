
$ErrorActionPreference = "Stop"

# =========================================================
# 1. CONFIGURATION
# =========================================================

$script:Root = $PSScriptRoot

$script:PrepareScript = Join-Path $Root "examples\prepare_demo.py"
$script:ClientScript = Join-Path $Root "examples\client_integration.py"

$venvPython = Join-Path $Root ".venv\Scripts\python.exe"

if (Test-Path $venvPython) {
    $script:Python = $venvPython
}
else {
    $script:Python = (Get-Command python -ErrorAction Stop).Source
}

$recordDirectory = Join-Path $Root "demo-recordings"
New-Item -ItemType Directory -Path $recordDirectory -Force |
    Out-Null

$timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"
$script:RecordFile = Join-Path $recordDirectory "demo_$timestamp.txt"

$script:StateDirectory = Join-Path $env:TEMP (
    "mcp-tool-guard-" + [guid]::NewGuid().ToString("N")
)

$script:TranscriptStarted = $false
$script:ToolIndex = @()


# =========================================================
# 2. DISPLAY HELPERS
# =========================================================

function Show-Banner {
    Clear-Host

    Write-Host ""
    Write-Host "  ======================================================" -ForegroundColor Cyan
    Write-Host "                    MCP TOOL GUARD                     " -ForegroundColor Cyan
    Write-Host "               CLIENT INTEGRATION DEMO                  " -ForegroundColor Magenta
    Write-Host "  ======================================================" -ForegroundColor Cyan
    Write-Host ""
}

function Show-Section {
    param([string]$Title)

    Write-Host ""
    Write-Host "  >>> $Title" -ForegroundColor Cyan
    Write-Host "  ------------------------------------------------------" -ForegroundColor DarkCyan
    Write-Host ""
}

function Show-Success {
    param([string]$Message)

    Write-Host "  [+] $Message" -ForegroundColor Green
}

function Show-Info {
    param([string]$Message)

    Write-Host "  [i] $Message" -ForegroundColor Cyan
}

function Show-Warning {
    param([string]$Message)

    Write-Host "  [!] $Message" -ForegroundColor Yellow
}

function Show-ErrorMessage {
    param([string]$Message)

    Write-Host "  [X] $Message" -ForegroundColor Red
}

function Wait-ForEnter {
    Write-Host ""
    [void](Read-Host "  Press Enter to continue")
    Write-Host ""
}


# =========================================================
# 3. PYTHON BACKEND EXECUTION
# =========================================================

function Invoke-PythonJson {
    param(
        [string]$ScriptPath,
        [string[]]$Arguments
    )

    $output = & $script:Python $ScriptPath @Arguments 2>&1
    $exitCode = $LASTEXITCODE

    if ($exitCode -ne 0) {
        throw ($output | Out-String)
    }

    $jsonText = ($output | ForEach-Object {
        [string]$_
    }) -join "`n"

    return ConvertFrom-Json -InputObject $jsonText
}


# =========================================================
# 4. DISPLAY ACTUAL CLIENT SOURCE CODE
# =========================================================

function Show-SourceSection {
    param(
        [string]$Title,
        [string]$Explanation,
        [string]$StartMarker,
        [string]$EndMarker
    )

    Show-Section $Title

    Write-Host "  $Explanation" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Actual client implementation:" -ForegroundColor Yellow
    Write-Host ""

    $lines = [System.IO.File]::ReadAllLines(
        $script:ClientScript
    )

    $start = -1
    $end = -1

    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i].Trim() -eq $StartMarker) {
            $start = $i
        }

        if ($lines[$i].Trim() -eq $EndMarker) {
            $end = $i
            break
        }
    }

    if ($start -lt 0 -or $end -le $start) {
        throw "Could not find source section: $Title"
    }

    for ($i = $start + 1; $i -lt $end; $i++) {
        Write-Host (
            "      {0,2} | " -f ($i + 1)
        ) -ForegroundColor DarkCyan -NoNewline

        Write-Host $lines[$i].TrimStart() -ForegroundColor White
    }
}


# =========================================================
# 5. STEP 1: SIMULATED MCP TOOL DISCOVERY
# =========================================================

function Show-Discovery {
    Show-Section "STEP 1 - MCP CLIENT: TOOL DISCOVERY"

    Show-Info "Simulating responses from connected MCP servers..."

    $setup = Invoke-PythonJson `
        -ScriptPath $script:PrepareScript `
        -Arguments @($script:StateDirectory)

    $indexPath = Join-Path `
        $script:StateDirectory `
        "discovered_tools.json"

    $script:ToolIndex = @(
        Get-Content -LiteralPath $indexPath -Raw |
            ConvertFrom-Json
    )

    Write-Host ""
    Write-Host "  CLIENT RECEIVED $($setup.received) ANNOUNCEMENTS" `
        -ForegroundColor Green

    Write-Host ""
    Write-Host "  ================ DISCOVERED TOOL INDEX ================" `
        -ForegroundColor Cyan

    for ($i = 0; $i -lt $script:ToolIndex.Count; $i++) {
        $tool = $script:ToolIndex[$i]

        Write-Host ""
        Write-Host "  TOOL #$($i + 1)" -ForegroundColor Yellow
        Write-Host "    Name        : $($tool.name)" -ForegroundColor White
        Write-Host "    Server ID   : $($tool.server_id)" -ForegroundColor Gray
        Write-Host "    Description : $($tool.description)" -ForegroundColor Gray
        Write-Host "    Signature   : Present" -ForegroundColor DarkGray
    }

    Write-Host ""
    Write-Host "  ======================================================" -ForegroundColor Cyan

    Show-Warning "Discovery does not establish trust."
    Show-Warning "All received announcements are still untrusted."
}


# =========================================================
# 6. STEPS 2-5: EXPLAIN THE CLIENT INTEGRATION
# =========================================================

function Explain-Integration {

    # STEP 2: LOAD TRUST REGISTRY

    Show-SourceSection `
        -Title "STEP 2 - LOAD THE TRUST REGISTRY" `
        -Explanation "The client loads the administrator public key and authenticates the signed registry." `
        -StartMarker "# DEMO_STEP_1_START" `
        -EndMarker "# DEMO_STEP_1_END"

    Write-Host ""
    Show-Info "The registry contains the providers and public keys authorized by the administrator."

    Wait-ForEnter


    # STEP 3: INITIALIZE GUARD

    Show-SourceSection `
        -Title "STEP 3 - INITIALIZE TOOL GUARD" `
        -Explanation "The client reads its discovered index and creates the defense component." `
        -StartMarker "# DEMO_STEP_2_START" `
        -EndMarker "# DEMO_STEP_2_END"

    Write-Host ""
    Show-Info "The client remains responsible for discovery. ToolGuard handles verification."

    Wait-ForEnter


    # STEP 4: FILTER ANNOUNCEMENTS

    Show-SourceSection `
        -Title "STEP 4 - VERIFY THE DISCOVERED TOOLS" `
        -Explanation "This is the main integration point: the client passes its complete tool index to the library." `
        -StartMarker "# DEMO_STEP_3_START" `
        -EndMarker "# DEMO_STEP_3_END"

    Write-Host ""
    Write-Host "      guard.filter_tools(tool_index)" -ForegroundColor Green
    Write-Host ""
    Show-Info "The library checks every announcement against the trusted registry."

    Wait-ForEnter


    # STEP 5: CONSUME RESULTS

    Show-SourceSection `
        -Title "STEP 5 - CONSUME THE RESULTS" `
        -Explanation "The client separates accepted tools from verification decisions." `
        -StartMarker "# DEMO_STEP_4_START" `
        -EndMarker "# DEMO_STEP_4_END"

    Write-Host ""
    Show-Success "The application will use the accepted catalogue."
    Show-Info "The decisions remain available for logging and auditing."
}


# =========================================================
# 7. STEP 6: EXECUTE THE CLIENT INTEGRATION
# =========================================================

function Run-Client {
    Show-Section "STEP 6 - EXECUTE THE CLIENT INTEGRATION"

    Show-Info "Running examples/client_integration.py..."
    Show-Info "The code being executed is the code shown in the previous steps."

    Write-Host ""

    $result = Invoke-PythonJson `
        -ScriptPath $script:ClientScript `
        -Arguments @($script:StateDirectory)

    Show-Success "ToolGuard returned its verification results."

    return $result
}


# =========================================================
# 8. STEP 7: DISPLAY ALL VERIFICATION DECISIONS
# =========================================================

function Show-Decisions {
    param($Result)

    Show-Section "STEP 7 - VERIFICATION DECISIONS"

    $reasonDescriptions = @{
        "ACCEPTED" = "Valid signature and authorized provider."
        "INVALID_SIGNATURE" = "Signature does not match the authorized public key."
        "PROVIDER_MISMATCH" = "Server identity is not authorized for this tool."
        "UNKNOWN_NAME" = "Tool name is absent from the trust registry."
        "MISSING_SIGNATURE" = "Required signature metadata is missing."
        "TIMEOUT" = "Verification exceeded its time limit."
        "ERROR" = "Verification could not be completed safely."
    }

    foreach ($decision in $Result.decisions) {

        Write-Host ""

        if ($decision.accepted) {
            Write-Host "  [ ACCEPTED ] $($decision.tool_name)" `
                -ForegroundColor Black `
                -BackgroundColor Green
        }
        else {
            Write-Host "  [ REJECTED ] $($decision.tool_name)" `
                -ForegroundColor White `
                -BackgroundColor Red
        }

        Write-Host "      Server ID : $($decision.server_id)" -ForegroundColor Gray

        if ($decision.accepted) {
            Write-Host "      Reason    : $($decision.reason)" -ForegroundColor Green
        }
        else {
            Write-Host "      Reason    : $($decision.reason)" -ForegroundColor Red
        }

        if ($reasonDescriptions.ContainsKey([string]$decision.reason)) {
            Write-Host "      Meaning   : $($reasonDescriptions[[string]$decision.reason])" `
                -ForegroundColor DarkGray
        }

        $keyId = $decision.key_id

        if ([string]::IsNullOrWhiteSpace([string]$keyId)) {
            $keyId = "N/A"
        }

        Write-Host "      Key ID    : $keyId" -ForegroundColor DarkGray
        Write-Host "      Time      : $($decision.verification_time_ms) ms" -ForegroundColor DarkGray
    }
}


# =========================================================
# 9. STEP 8: DISPLAY THE ACCEPTED TOOL CATALOGUE
# =========================================================

function Show-Results {
    param($Result)

    Show-Section "STEP 8 - CLIENT: ACCEPTED TOOL CATALOGUE"

    Write-Host "  These tools are now available to the application:" `
        -ForegroundColor White

    $catalogue = @($Result.catalogue)

    if ($catalogue.Count -eq 0) {
        Show-ErrorMessage "No tools were accepted."
    }
    else {
        foreach ($tool in $catalogue) {
            Write-Host ""
            Write-Host "    [+] $($tool.name)" -ForegroundColor Green
            Write-Host "        Provider: $($tool.server_id)" -ForegroundColor Gray
        }
    }

    Show-Section "FINAL SUMMARY"

    Write-Host "      Announcements received : $($Result.summary.received)" `
        -ForegroundColor White

    Write-Host "      Tools accepted         : $($Result.summary.accepted)" `
        -ForegroundColor Green

    Write-Host "      Tools rejected         : $($Result.summary.rejected)" `
        -ForegroundColor Red

    Write-Host ""

    if (
        $Result.summary.received -eq 5 -and
        $Result.summary.accepted -eq 2 -and
        $Result.summary.rejected -eq 3
    ) {
        Write-Host "  ======================================================" -ForegroundColor Green
        Write-Host "              DEMONSTRATION SUCCESSFUL                  " -ForegroundColor Green
        Write-Host "  ======================================================" -ForegroundColor Green
    }
    else {
        Show-Warning "Unexpected result distribution. Inspect the decisions."
    }
}


# =========================================================
# 10. MAIN EXECUTION
# =========================================================

try {
    if (-not (Test-Path $script:PrepareScript)) {
        throw "Missing file: examples\prepare_demo.py"
    }

    if (-not (Test-Path $script:ClientScript)) {
        throw "Missing file: examples\client_integration.py"
    }

    New-Item -ItemType Directory -Path $script:StateDirectory -Force |
        Out-Null

    Start-Transcript -Path $script:RecordFile | Out-Null
    $script:TranscriptStarted = $true

    Show-Banner

    Show-Success "Demo environment initialized."
    Show-Info "Temporary identities and a signed trust registry will be generated."
    Show-Info "No real MCP servers or external services are contacted."

    Wait-ForEnter

    # STEP 1: DISCOVERY
    Show-Discovery

    Wait-ForEnter

    # STEPS 2-5: CLIENT INTEGRATION
    Explain-Integration

    Wait-ForEnter

    # STEP 6: EXECUTION
    $result = Run-Client

    Wait-ForEnter

    # STEP 7: DECISIONS
    Show-Decisions -Result $result

    Wait-ForEnter

    # STEP 8: ACCEPTED CATALOGUE
    Show-Results -Result $result

    Write-Host ""
    Write-Host "  Recording saved to:" -ForegroundColor Yellow
    Write-Host "  $script:RecordFile" -ForegroundColor White
}
catch {
    Write-Host ""
    Show-ErrorMessage "$_"
    Write-Host ""
    Write-Host "  Demonstration stopped." -ForegroundColor Red
}
finally {
    if ($script:TranscriptStarted) {
        Stop-Transcript | Out-Null
    }

    if (Test-Path $script:StateDirectory) {
        Remove-Item -LiteralPath $script:StateDirectory -Recurse -Force
    }
}
