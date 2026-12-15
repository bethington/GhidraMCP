# GhidraMCP Plugin Deployment Script
# Automatically builds, deploys, and restarts Ghidra with the updated plugin

param(
    [string]$GhidraPath,
    [switch]$Help
)

if ($Help) {
    Write-Host "GhidraMCP Plugin Deployment Script"
    Write-Host "==================================="
    Write-Host ""
    Write-Host "Usage: .\deploy-plugin.ps1 [-GhidraPath <path>] [-Help]"
    Write-Host ""
    Write-Host "Parameters:"
    Write-Host "    -GhidraPath   Optional. Specify custom Ghidra installation directory"
    Write-Host "                 If not provided, auto-detects from user directory"
    Write-Host ""
    Write-Host "    -Help        Show this help message"
    Write-Host ""
    Write-Host "Example:"
    Write-Host "    .\deploy-plugin.ps1"
    exit 0
}

Write-Host "========================================" -ForegroundColor Cyan
Write-Host "GhidraMCP Plugin Deployment" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan

# Step 1: Build the plugin
Write-Host ""
Write-Host "[1/5] Building plugin with Gradle..." -ForegroundColor Yellow
$buildOutput = & .\gradlew.bat build 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "  Build failed!" -ForegroundColor Red
    Write-Host $buildOutput
    exit 1
}
Write-Host "  Build successful" -ForegroundColor Green

$jarPath = ".\build\libs\GhidraMCP.jar"
if (Test-Path $jarPath) {
    $jarInfo = Get-Item $jarPath
    $sizeKB = [math]::Round($jarInfo.Length / 1024, 2)
    Write-Host "  JAR size: $sizeKB kilobytes" -ForegroundColor Gray
    Write-Host "  Modified:" $jarInfo.LastWriteTime -ForegroundColor Gray
} else {
    Write-Host "  JAR not found at $jarPath" -ForegroundColor Red
    exit 1
}

# Step 2: Locate Ghidra installation
Write-Host ""
Write-Host "[2/5] Locating Ghidra installation..." -ForegroundColor Yellow

$ghidraUserDirs = @(
    (Join-Path $env:APPDATA "ghidra"),
    (Join-Path $env:USERPROFILE ".ghidra")
)
$extensionDirs = @()

if ($GhidraPath) {
    if (Test-Path $GhidraPath) {
        Write-Host "  Using specified Ghidra path: $GhidraPath" -ForegroundColor Gray
        $extensionDirs += Join-Path $GhidraPath "Extensions"
    } else {
        Write-Host "  Specified path does not exist: $GhidraPath" -ForegroundColor Red
        exit 1
    }
} else {
    # Auto-detect from user directories
    $foundVersion = $false
    
    foreach ($ghidraUserDir in $ghidraUserDirs) {
        if (Test-Path $ghidraUserDir) {
            $versionDirs = Get-ChildItem $ghidraUserDir -Directory | Where-Object { $_.Name -match "^\.?ghidra_\d+\.\d+(\.\d+)?.*_PUBLIC$" }
            
            if ($versionDirs.Count -gt 0) {
                # Use the most recent version (sort by version number properly)
                $latestVersion = $versionDirs | Sort-Object { 
                    if ($_.Name -match "ghidra_(\d+)\.(\d+)(?:\.(\d+))?") {
                        $patch = if ($matches[3]) { $matches[3] } else { 0 }
                        [version]"$($matches[1]).$($matches[2]).$patch"
                    }
                } -Descending | Select-Object -First 1
                Write-Host "  Found Ghidra user directory:" $latestVersion.Name -ForegroundColor Green
                Write-Host "  Location: $($latestVersion.FullName)" -ForegroundColor Gray
                
                $extensionsDir = Join-Path $latestVersion.FullName "Extensions"
                if (-not (Test-Path $extensionsDir)) {
                    Write-Host "  Creating Extensions directory..." -ForegroundColor Gray
                    New-Item -ItemType Directory -Path $extensionsDir -Force | Out-Null
                }
                
                $extensionDirs += $extensionsDir
                $foundVersion = $true
                break
            }
        }
    }
    
    if (-not $foundVersion) {
        Write-Host "  Ghidra user directory not found" -ForegroundColor Red
        Write-Host "  Searched locations:" -ForegroundColor Yellow
        foreach ($dir in $ghidraUserDirs) {
            Write-Host "    - $dir" -ForegroundColor Yellow
        }
        Write-Host "  Run Ghidra at least once or specify -GhidraPath" -ForegroundColor Yellow
        exit 1
    }
}

# Step 3: Stop Ghidra if running
Write-Host ""
Write-Host "[3/5] Checking for running Ghidra processes..." -ForegroundColor Yellow
$ghidraProcesses = Get-Process | Where-Object { $_.ProcessName -match "ghidra|Ghidra" }

if ($ghidraProcesses) {
    Write-Host "  Found" $ghidraProcesses.Count "Ghidra process(es) running" -ForegroundColor Yellow
    Write-Host "  Attempting graceful shutdown..." -ForegroundColor Gray
    
    foreach ($proc in $ghidraProcesses) {
        try {
            $proc.CloseMainWindow() | Out-Null
        } catch {
            Write-Host "  Warning: Could not close window for PID" $proc.Id -ForegroundColor Yellow
        }
    }
    
    Write-Host "  Waiting 10 seconds for processes to close..." -ForegroundColor Gray
    Start-Sleep -Seconds 10
    
    $stillRunning = Get-Process | Where-Object { $_.ProcessName -match "ghidra|Ghidra" }
    if ($stillRunning) {
        Write-Host "  Processes still running, forcing termination..." -ForegroundColor Yellow
        $stillRunning | Stop-Process -Force
        Start-Sleep -Seconds 2
    }
    
    Write-Host "  Ghidra processes stopped" -ForegroundColor Green
} else {
    Write-Host "  No Ghidra processes detected" -ForegroundColor Gray
}

# Step 4: Deploy JAR
Write-Host ""
Write-Host "[4/5] Deploying plugin JAR..." -ForegroundColor Yellow

foreach ($extensionDir in $extensionDirs) {
    $targetDir = Join-Path $extensionDir "GhidraMCP"
    
    if (-not (Test-Path $targetDir)) {
        Write-Host "  Creating extension directory..." -ForegroundColor Gray
        New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
    }
    
    $targetPath = Join-Path $targetDir "GhidraMCP.jar"
    
    try {
        Copy-Item $jarPath -Destination $targetPath -Force
        Write-Host "  Deployed to: $targetPath" -ForegroundColor Green
    } catch {
        Write-Host "  Failed to copy JAR:" $_ -ForegroundColor Red
        exit 1
    }
}

# Step 5: Restart Ghidra
Write-Host ""
Write-Host "[5/5] Attempting to restart Ghidra..." -ForegroundColor Yellow

$ghidraPaths = @(
    "C:\ghidra_11.2.1_PUBLIC\ghidraRun.bat",
    "C:\ghidra_11.2_PUBLIC\ghidraRun.bat",
    "C:\ghidra_11.1_PUBLIC\ghidraRun.bat",
    "C:\Program Files\ghidra\ghidraRun.bat",
    "$env:USERPROFILE\ghidra\ghidraRun.bat"
)

if ($GhidraPath) {
    $ghidraPaths = @(Join-Path $GhidraPath "ghidraRun.bat") + $ghidraPaths
}

$ghidraExe = $null
foreach ($path in $ghidraPaths) {
    if (Test-Path $path) {
        $ghidraExe = $path
        break
    }
}

if ($ghidraExe) {
    Write-Host "  Starting Ghidra from: $ghidraExe" -ForegroundColor Gray
    Start-Process $ghidraExe
    Write-Host "  Ghidra launched" -ForegroundColor Green
} else {
    Write-Host "  Could not auto-detect Ghidra installation" -ForegroundColor Yellow
    Write-Host "  Please start Ghidra manually from your installation directory" -ForegroundColor White
}

# Summary
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "Deployment Complete!" -ForegroundColor Green
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  1. Open your project in Ghidra" -ForegroundColor White
Write-Host "  2. Verify plugin is loaded" -ForegroundColor White  
Write-Host "  3. Run test script: test-endpoints.ps1" -ForegroundColor White
Write-Host ""
