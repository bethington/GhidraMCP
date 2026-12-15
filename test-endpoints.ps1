# Test script to verify GhidraMCP endpoints
Write-Host "Testing GhidraMCP endpoints..." -ForegroundColor Cyan

# Test 1: Get plate comment endpoint
Write-Host "`n1. Testing get_plate_comment endpoint..." -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "http://127.0.0.1:8089/get_plate_comment?address=0x6fdd6fac" -Method GET -TimeoutSec 5
    Write-Host "  ✓ Endpoint exists" -ForegroundColor Green
    Write-Host "  Response: $($response | ConvertTo-Json -Depth 3)" -ForegroundColor Gray
} catch {
    Write-Host "  ✗ Endpoint failed: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 2: Analyze function completeness (check for escaped char detection)
Write-Host "`n2. Testing analyze_function_completeness..." -ForegroundColor Yellow
try {
    $response = Invoke-RestMethod -Uri "http://127.0.0.1:8089/analyze_function_completeness?function_address=0x6fdd6fac" -Method GET -TimeoutSec 5
    Write-Host "  ✓ Endpoint exists" -ForegroundColor Green
    Write-Host "  Completeness Score: $($response.completeness_score)" -ForegroundColor Gray
    Write-Host "  Has Plate Comment: $($response.has_plate_comment)" -ForegroundColor Gray
    if ($response.PSObject.Properties.Name -contains "has_escaped_chars_in_comment") {
        Write-Host "  Has Escaped Chars: $($response.has_escaped_chars_in_comment)" -ForegroundColor Gray
    } else {
        Write-Host "  Has Escaped Chars field: NOT PRESENT (old version)" -ForegroundColor Yellow
    }
} catch {
    Write-Host "  ✗ Endpoint failed: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "`nTest complete!" -ForegroundColor Cyan
