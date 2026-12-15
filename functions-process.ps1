param(
    [switch]$Reverse,
    [switch]$Single,
    [string]$Function,
    [string]$Model = "claude-sonnet-4-20250514",
    [switch]$Help,
    [int]$MaxRetries = 3,
    [int]$DelayBetweenFunctions = 2,
    [int]$MinScore = 0,
    [int]$MaxScore = 99,
    [switch]$DryRun,
    [switch]$SkipValidation
)

$todoFile = ".\FunctionsTodo.txt"
$promptFile = ".\FUNCTION_DOC_WORKFLOW_V2.md"
$logFile = ".\logs\functions-process-$(Get-Date -Format 'yyyyMMdd-HHmmss').log"
$checkpointFile = ".\functions-progress.json"
$outputDir = ".\output"

# Create directories if they don't exist
New-Item -ItemType Directory -Force -Path ".\logs" | Out-Null
New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

# Create directories if they don't exist
New-Item -ItemType Directory -Force -Path ".\logs" | Out-Null
New-Item -ItemType Directory -Force -Path $outputDir | Out-Null

# Check if prompt file exists, if not use a default prompt
if (-not (Test-Path $promptFile)) {
    Write-Host "WARNING: Prompt file not found at $promptFile" -ForegroundColor Yellow
    Write-Host "Using embedded default workflow prompt..." -ForegroundColor Yellow
    $defaultPrompt = $true
} else {
    $defaultPrompt = $false
}

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $logEntry = "[$timestamp] [$Level] $Message"
    Add-Content $logFile $logEntry
}

function Show-Help {
    Write-Host "functions-process.ps1 - Function Processing with MCP"
    Write-Host ""
    Write-Host "OPTIONS:"
    Write-Host "  -Single              Process one function and stop"
    Write-Host "  -Function <name>     Process specific function"
    Write-Host "  -Reverse             Process from bottom to top"
    Write-Host "  -Model <model>       Claude model to use (default: claude-sonnet-4-20250514)"
    Write-Host "  -MaxRetries <n>      Maximum retry attempts (default: 3)"
    Write-Host "  -DelayBetweenFunctions <n>  Seconds between functions (default: 2)"
    Write-Host "  -MinScore <n>        Only process functions with score >= n (default: 0)"
    Write-Host "  -MaxScore <n>        Only process functions with score <= n (default: 99)"
    Write-Host "  -DryRun              Preview what will be processed without changes"
    Write-Host "  -SkipValidation      Skip post-processing validation checks"
    Write-Host "  -Help                Show this help"
    Write-Host ""
    Write-Host "EXAMPLES:"
    Write-Host "  .\functions-process.ps1                           # Process all incomplete functions"
    Write-Host "  .\functions-process.ps1 -Single                   # Process one function"
    Write-Host "  .\functions-process.ps1 -Function FUN_123         # Process specific function"
    Write-Host "  .\functions-process.ps1 -Reverse                  # Process from bottom"
    Write-Host "  .\functions-process.ps1 -MaxScore 50              # Only process poorly documented functions"
    Write-Host "  .\functions-process.ps1 -DryRun                   # Preview without making changes"
    exit 0
}

function Test-WorkflowCompliance {
    param([string]$output, [string]$funcName, [float]$initialScore)
    
    $issues = @()
    
    # Check if MCP tools were actually called
    $toolCallPatterns = @(
        'mcp_ghidra_decompile_function',
        'mcp_ghidra_get_function_variables',
        'mcp_ghidra_batch_rename',
        'mcp_ghidra_set_function_prototype',
        'mcp_ghidra_set_plate_comment',
        'mcp_ghidra_batch_set_comments'
    )
    
    $toolsCalled = $false
    foreach ($pattern in $toolCallPatterns) {
        if ($output -match $pattern) {
            $toolsCalled = $true
            break
        }
    }
    
    if (-not $toolsCalled) {
        $issues += "No MCP tool calls detected - may have only provided suggestions"
    }
    
    # Check for common anti-patterns
    if ($output -match "(?i)(you should|you could|consider|recommend|suggest)") {
        $issues += "Output contains suggestions rather than actions taken"
    }
    
    if ($output -match "(?i)(would|might|could be)") {
        $issues += "Output uses conditional language indicating no action taken"
    }
    
    # Check if workflow steps were mentioned
    if ($output -notmatch "(?i)(decompil|variable|prototype|plate comment|hungarian)") {
        $issues += "Output doesn't mention key workflow elements"
    }
    
    return $issues
}

function Process-Function {
    param([string]$funcName, [string]$address = "")
    
    if ($address) {
        Write-Host "Processing: $funcName @ $address" -ForegroundColor Green
    } else {
        Write-Host "Processing: $funcName" -ForegroundColor Green
    }
    
    Write-Log "Processing function: $funcName @ $address"
    
    # Check and fix escaped characters in plate comment FIRST (before checking completeness)
    if ($address) {
        Write-Host "Checking plate comment for escaped characters..." -ForegroundColor Cyan
        try {
            $plateCommentUrl = "http://127.0.0.1:8089/get_plate_comment?address=0x$address"
            $plateCommentResponse = Invoke-RestMethod -Uri $plateCommentUrl -Method GET -TimeoutSec 10
            
            if ($plateCommentResponse -and $plateCommentResponse.comment) {
                $originalComment = $plateCommentResponse.comment
                
                # Check if comment contains escaped characters (in the JSON, they'll be literal \n strings)
                if ($originalComment -match '\\n|\\t|\\r') {
                    Write-Host "  Found escaped characters in plate comment, fixing..." -ForegroundColor Yellow
                    Write-Log "Fixing escaped characters in plate comment for $funcName" "WARN"
                    
                    # The comment from JSON has literal \n strings that need to become actual newlines
                    # First unescape from JSON (\\n becomes \n), then replace escaped chars with actual chars
                    $fixedComment = $originalComment -replace '\\n', "`n"
                    $fixedComment = $fixedComment -replace '\\t', "`t"
                    $fixedComment = $fixedComment -replace '\\r', "`r"
                    
                    # Update the plate comment with fixed version
                    $setPlateUrl = "http://127.0.0.1:8089/set_plate_comment"
                    $body = @{
                        function_address = "0x$address"
                        comment = $fixedComment
                    } | ConvertTo-Json
                    
                    Invoke-RestMethod -Uri $setPlateUrl -Method POST -Body $body -ContentType "application/json" -TimeoutSec 10 | Out-Null
                    Write-Host "  Fixed escaped characters in plate comment" -ForegroundColor Green
                    Write-Log "Successfully fixed escaped characters in plate comment for $funcName"
                }
            }
        } catch {
            Write-Host "  Could not check/fix plate comment: $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log "Plate comment check/fix failed: $($_.Exception.Message)" "WARN"
        }
    }
    
    # Check function completeness
    Write-Host "Checking function completeness..." -ForegroundColor Cyan
    $completenessInfo = ""
    if ($address) {
        try {
            $completenessUrl = "http://127.0.0.1:8089/analyze_function_completeness?function_address=0x$address"
            $completenessResponse = Invoke-RestMethod -Uri $completenessUrl -Method GET -TimeoutSec 10
            
            if ($completenessResponse) {
                $score = $completenessResponse.completeness_score
                $hasCustomName = $completenessResponse.has_custom_name
                $hasPrototype = $completenessResponse.has_prototype
                $hasCallingConvention = $completenessResponse.has_calling_convention
                $hasPlateComment = $completenessResponse.has_plate_comment
                $undefinedVars = $completenessResponse.undefined_variables
                
                # Build missing items list
                $missingItems = @()
                if (-not $hasCustomName) { $missingItems += "Custom function name (currently has default FUN_ name)" }
                if (-not $hasPrototype) { $missingItems += "Function prototype with typed parameters" }
                if (-not $hasCallingConvention) { $missingItems += "Calling convention specification" }
                if (-not $hasPlateComment) { $missingItems += "Plate comment (function header documentation)" }
                if ($undefinedVars -gt 0) { $missingItems += "$undefinedVars undefined variable(s) need renaming" }
                
                $missingItemsText = if ($missingItems.Count -gt 0) {
                    "`n`nMissing Documentation Elements:`n" + ($missingItems | ForEach-Object { "  - $_" }) -join "`n"
                } else {
                    "`n`nAll core documentation elements are present."
                }
                
                $completenessInfo = @"

---

## FUNCTION COMPLETENESS ANALYSIS

**Current Completeness Score: $score/100**

Status Summary:
- Custom Name: $(if ($hasCustomName) { "✓ Present" } else { "✗ MISSING" })
- Function Prototype: $(if ($hasPrototype) { "✓ Present" } else { "✗ MISSING" })
- Calling Convention: $(if ($hasCallingConvention) { "✓ Present" } else { "✗ MISSING" })
- Plate Comment: $(if ($hasPlateComment) { "✓ Present" } else { "✗ MISSING" })
- Undefined Variables: $(if ($undefinedVars -eq 0) { "✓ None" } else { "✗ $undefinedVars need attention" })
$missingItemsText

**PRIORITY:** Focus on completing the missing elements above to achieve 100/100 completeness score.

---
"@
                Write-Host "  Completeness Score: $score/100" -ForegroundColor $(if ($score -ge 75) { "Green" } elseif ($score -ge 50) { "Yellow" } else { "Red" })
                Write-Log "Initial completeness score: $score/100"
                if ($missingItems.Count -gt 0) {
                    Write-Host "  Missing: $($missingItems.Count) item(s)" -ForegroundColor Yellow
                    Write-Log "Missing items: $($missingItems -join ', ')"
                }
                
                # Check if function should be skipped based on score filter
                if ($score -lt $MinScore -or $score -gt $MaxScore) {
                    Write-Host "  Skipping (score $score outside range $MinScore-$MaxScore)" -ForegroundColor Yellow
                    Write-Log "Skipped $funcName - score $score outside filter range"
                    return "skip"
                }
            }
        } catch {
            Write-Host "  Warning: Could not check completeness: $($_.Exception.Message)" -ForegroundColor Yellow
            Write-Log "Completeness check failed: $($_.Exception.Message)" "ERROR"
        }
    }
    
    # Load the optimized prompt template
    if ($defaultPrompt) {
        # Use embedded minimal workflow prompt
        $basePrompt = @"
# FUNCTION DOCUMENTATION WORKFLOW V2

You are documenting functions in a Ghidra reverse engineering project using the GhidraMCP tools available to you.

## AVAILABLE MCP TOOLS

You have access to Ghidra MCP tools including:
- mcp_ghidra_decompile_function: Get decompiled code
- mcp_ghidra_get_function_variables: List all variables in a function
- mcp_ghidra_batch_rename_function_components: Rename function and variables atomically
- mcp_ghidra_batch_set_variable_types: Set types for multiple variables
- mcp_ghidra_batch_set_comments: Set multiple comments in one operation
- mcp_ghidra_set_function_prototype: Set function prototype
- And many more...

## WORKFLOW STEPS

For the target function specified below, execute these steps using the MCP tools:

1. **Decompile the function**: Call mcp_ghidra_decompile_function with the function name
2. **Get variables**: Call mcp_ghidra_get_function_variables to see all parameters and locals
3. **Analyze completeness**: Review the completeness analysis provided below
4. **Apply fixes for missing elements**:
   - If missing custom name: Rename function using batch_rename_function_components
   - If missing prototype: Set prototype with set_function_prototype
   - If missing calling convention: Include in prototype
   - If missing plate comment: Add using batch_set_comments
   - If undefined variables exist: Rename them using batch_rename_function_components
5. **Verify changes**: Call the appropriate tools to confirm changes were applied

## GUIDING PRINCIPLES

- Use descriptive, meaningful names that reflect purpose
- Document what the function does, not how it does it
- Focus on missing elements identified in the completeness analysis
- **IMPORTANT**: Actually call the MCP tools to make changes in Ghidra - don't just describe what should be done
- Use batch operations for efficiency
- **CRITICAL**: When writing plate comments, use actual newlines in the string, NOT escaped characters like \n or \t. The MCP tools handle proper formatting automatically.
"@
    } else {
        if (-not (Test-Path $promptFile)) {
            Write-Host "ERROR: Prompt file not found at $promptFile" -ForegroundColor Red
            return $false
        }
        $basePrompt = Get-Content $promptFile -Raw
    }
    
    # Inject the specific function name and completeness info into the prompt
    $prompt = $prompt + "`n`n## TARGET FUNCTION TO DOCUMENT`n`nFunction Name: **$funcName**$(if ($address) { "`nFunction Address: **0x$address**" })$completenessInfo`n`n**BEGIN DOCUMENTATION:** Proceed with complete and thorough documentation of this function following the workflow above."
    
    # Check prompt size
    $promptSize = [System.Text.Encoding]::UTF8.GetByteCount($prompt)
    Write-Log "Prompt size: $promptSize bytes"
    if ($promptSize -gt 180000) {
        Write-Host "  WARNING: Large prompt ($promptSize bytes), may hit context limits" -ForegroundColor Yellow
        Write-Log "Large prompt warning: $promptSize bytes" "WARN"
    }
    
    try {
        $env:NODE_OPTIONS = "--max-old-space-size=8192"
        Write-Host "Invoking Claude with MCP..." -ForegroundColor Cyan
        Write-Log "Invoking Claude for $funcName with model $Model"
        
        # Retry logic with exponential backoff
        $retryCount = 0
        $backoffSeconds = 2
        $success = $false
        $output = ""
        
        while ($retryCount -lt $MaxRetries) {
            $output = echo $prompt | claude --model $Model 2>&1
            $exitCode = $LASTEXITCODE
            
            if ($exitCode -eq 0) {
                $success = $true
                break
            }
            
            $retryCount++
            if ($retryCount -lt $MaxRetries) {
                Write-Host "  Retry $retryCount/$MaxRetries after $backoffSeconds seconds..." -ForegroundColor Yellow
                Write-Log "Retry attempt $retryCount after failure" "WARN"
                Start-Sleep -Seconds $backoffSeconds
                $backoffSeconds *= 2
            }
        }
        
        if ($success) {
            Write-Host "Success!" -ForegroundColor Green
            Write-Log "Successfully processed $funcName"
            
            # Save output to file
            $outputFile = Join-Path $outputDir "$funcName-$(Get-Date -Format 'yyyyMMdd-HHmmss').txt"
            $output | Out-File $outputFile -Encoding UTF8
            Write-Host "  Output saved to: $outputFile" -ForegroundColor Gray
            
            # Check workflow compliance
            $complianceIssues = Test-WorkflowCompliance -output $output -funcName $funcName -initialScore $score
            if ($complianceIssues.Count -gt 0) {
                Write-Host "  WORKFLOW COMPLIANCE ISSUES:" -ForegroundColor Yellow
                foreach ($issue in $complianceIssues) {
                    Write-Host "    - $issue" -ForegroundColor Yellow
                    Write-Log "Compliance issue for ${funcName}: $issue" "WARN"
                }
            }
            
            Write-Host $output
            
            # Post-processing validation
            if (-not $SkipValidation -and $address) {
                Write-Host "  Validating changes..." -ForegroundColor Cyan
                Start-Sleep -Seconds 2
                
                try {
                    $newResponse = Invoke-RestMethod -Uri "http://127.0.0.1:8089/analyze_function_completeness?function_address=0x$address" -Method GET -TimeoutSec 10
                    $newScore = $newResponse.completeness_score
                    
                    if ($newScore -gt $score) {
                        $improvement = $newScore - $score
                        Write-Host "  Improved: $score -> $newScore (+$improvement)" -ForegroundColor Green
                        Write-Log "Score improved from $score to $newScore for $funcName"
                    } elseif ($newScore -eq $score) {
                        Write-Host "  No change: Score remains $score" -ForegroundColor Yellow
                        Write-Log "No score improvement for $funcName (remains $score)" "WARN"
                    } else {
                        Write-Host "  WARNING: Score decreased: $score -> $newScore" -ForegroundColor Red
                        Write-Log "Score decreased from $score to $newScore for $funcName" "ERROR"
                    }
                } catch {
                    Write-Host "  Could not validate changes: $($_.Exception.Message)" -ForegroundColor Yellow
                    Write-Log "Validation failed: $($_.Exception.Message)" "WARN"
                }
            }
            
            # Save checkpoint
            $checkpoint = @{
                LastProcessed = $funcName
                Address = $address
                Timestamp = Get-Date -Format "o"
                InitialScore = $score
                Model = $Model
            }
            $checkpoint | ConvertTo-Json | Set-Content $checkpointFile
            
            return $true
        } else {
            Write-Host "Failed after $MaxRetries attempts" -ForegroundColor Red
            Write-Host $output
            Write-Log "Failed to process $funcName after $MaxRetries attempts" "ERROR"
            Write-Log "Error output: $output" "ERROR"
            return $false
        }
    }
    finally {
        $env:NODE_OPTIONS = $null
    }
}

if ($Help) { Show-Help }

Write-Log "Script started with parameters: Reverse=$Reverse, Single=$Single, Model=$Model, MinScore=$MinScore, MaxScore=$MaxScore, DryRun=$DryRun"

# Check for previous checkpoint
if (Test-Path $checkpointFile) {
    $lastCheckpoint = Get-Content $checkpointFile | ConvertFrom-Json
    Write-Host "Last checkpoint: $($lastCheckpoint.LastProcessed) @ $($lastCheckpoint.Address) at $($lastCheckpoint.Timestamp)" -ForegroundColor Cyan
    Write-Host "  Initial Score: $($lastCheckpoint.InitialScore)/100" -ForegroundColor Cyan
    Write-Log "Resuming from checkpoint: $($lastCheckpoint.LastProcessed)"
}

if ($Function) {
    if ($DryRun) {
        Write-Host "DRY RUN: Would process function $Function" -ForegroundColor Cyan
        exit 0
    }
    
    $success = Process-Function $Function
    if ($success) {
        $content = Get-Content $todoFile -Raw
        $updated = $content -replace "\[\s*\]\s+$Function\s+@", "[X] $Function @"
        Set-Content $todoFile $updated -NoNewline
        Write-Log "Marked $Function as complete in todo file"
    }
    exit 0
}

# Main processing loop
$content = Get-Content $todoFile
$pending = $content | Where-Object { $_ -match '^\[ \] (.+?) @ ([0-9a-fA-F]+)' }

if ($pending.Count -eq 0) {
    Write-Host "No pending functions to process" -ForegroundColor Green
    Write-Log "No pending functions found"
    exit 0
}

Write-Host "Found $($pending.Count) pending functions" -ForegroundColor Cyan
Write-Log "Found $($pending.Count) pending functions"

if ($DryRun) {
    Write-Host "`nDRY RUN MODE - Showing functions that would be processed:`n" -ForegroundColor Cyan
    $previewCount = 0
    
    foreach ($line in $pending) {
        $matches = [regex]::Match($line, '^\[ \] (.+?) @ ([0-9a-fA-F]+)')
        $funcName = $matches.Groups[1].Value
        $address = $matches.Groups[2].Value
        
        # Check score if filtering
        if ($MinScore -gt 0 -or $MaxScore -lt 100) {
            try {
                $completenessUrl = "http://127.0.0.1:8089/analyze_function_completeness?function_address=0x$address"
                $completenessResponse = Invoke-RestMethod -Uri $completenessUrl -Method GET -TimeoutSec 10
                $score = $completenessResponse.completeness_score
                
                if ($score -ge $MinScore -and $score -le $MaxScore) {
                    Write-Host "  $funcName @ $address (Score: $score/100)" -ForegroundColor White
                    $previewCount++
                } else {
                    Write-Host "  [SKIP] $funcName @ $address (Score: $score/100 - outside filter)" -ForegroundColor DarkGray
                }
            } catch {
                Write-Host "  $funcName @ $address (Score: unknown)" -ForegroundColor White
                $previewCount++
            }
        } else {
            Write-Host "  $funcName @ $address" -ForegroundColor White
            $previewCount++
        }
        
        if ($Single -and $previewCount -ge 1) { break }
    }
    
    Write-Host "`nWould process $previewCount function(s)" -ForegroundColor Cyan
    exit 0
}

$processedCount = 0
$successCount = 0
$failCount = 0

while ($true) {
    $content = Get-Content $todoFile
    $pending = $content | Where-Object { $_ -match '^\[ \] (.+?) @ ([0-9a-fA-F]+)' }
    
    if ($pending.Count -eq 0) { break }
    
    $line = if ($Reverse) { $pending | Select-Object -Last 1 } else { $pending | Select-Object -First 1 }
    $matches = [regex]::Match($line, '^\[ \] (.+?) @ ([0-9a-fA-F]+)')
    $funcName = $matches.Groups[1].Value
    $address = $matches.Groups[2].Value
    
    Write-Host "`n$($pending.Count) remaining" -ForegroundColor Yellow
    $result = Process-Function $funcName $address
    
    $processedCount++
    if ($result -eq "skip") {
        # Function was skipped due to score filter, mark as complete to avoid reprocessing
        Write-Host "  Marking as complete (skipped)" -ForegroundColor Gray
        $content = Get-Content $todoFile -Raw
        $escapedFuncName = [regex]::Escape($funcName)
        $updated = $content -replace "\[\s*\]\s+$escapedFuncName\s+@", "[X] $funcName @"
        Set-Content $todoFile $updated -NoNewline
        Write-Log "Marked $funcName as complete (skipped due to filter)"
    } elseif ($result) {
        $successCount++
        $content = Get-Content $todoFile -Raw
        $escapedFuncName = [regex]::Escape($funcName)
        $updated = $content -replace "\[\s*\]\s+$escapedFuncName\s+@", "[X] $funcName @"
        Set-Content $todoFile $updated -NoNewline
        Write-Log "Marked $funcName as complete"
    } else {
        $failCount++
        Write-Log "Failed to process $funcName" "ERROR"
    }
    
    if ($Single) { break }
    
    if ($pending.Count -gt 1) {
        Write-Host "Waiting $DelayBetweenFunctions seconds before next function..." -ForegroundColor Gray
        Start-Sleep -Seconds $DelayBetweenFunctions
    }
}

# Summary
Write-Host "`n========================================" -ForegroundColor Cyan
Write-Host "Processing Summary" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Total Processed: $processedCount" -ForegroundColor White
Write-Host "Successful: $successCount" -ForegroundColor Green
Write-Host "Failed: $failCount" -ForegroundColor Red
Write-Host "Log file: $logFile" -ForegroundColor Gray
Write-Host "========================================" -ForegroundColor Cyan

Write-Log "Processing completed: $processedCount processed, $successCount successful, $failCount failed"
