# PowerShell script to download protoc and compile gRPC protobuf definitions locally

$ProjectRoot = "D:\monitor-server"
$BinDir = "$ProjectRoot\.bin"
$ProtocZip = "$BinDir\protoc.zip"
$ProtocExe = "$BinDir\bin\protoc.exe"

# 1. Create .bin directory if not exists
if (-not (Test-Path $BinDir)) {
    New-Item -ItemType Directory -Path $BinDir -Force | Out-Null
}

# 2. Download protoc if not present
if (-not (Test-Path $ProtocExe)) {
    Write-Host "Downloading protoc compiler..." -ForegroundColor Cyan
    $Url = "https://github.com/protocolbuffers/protobuf/releases/download/v26.1/protoc-26.1-win64.zip"
    Invoke-WebRequest -Uri $Url -OutFile $ProtocZip
    
    Write-Host "Extracting protoc compiler..." -ForegroundColor Cyan
    Expand-Archive -Path $ProtocZip -DestinationPath $BinDir -Force
    Remove-Item -Path $ProtocZip -Force
} else {
    Write-Host "protoc compiler already exists in .bin directory." -ForegroundColor Green
}

# 3. Ensure Go protoc plugins are installed in GOPATH
Write-Host "Installing protoc-gen-go plugin..." -ForegroundColor Cyan
go install google.golang.org/protobuf/cmd/protoc-gen-go@latest

Write-Host "Installing protoc-gen-go-grpc plugin..." -ForegroundColor Cyan
go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@latest

# Add GOPATH bin to env PATH if not already present
$GoPath = go env GOPATH
$GoBin = "$GoPath\bin"
if ($env:PATH -notlike "*$GoBin*") {
    $env:PATH = "$GoBin;$env:PATH"
}

# 4. Create pb output directory
$PbOutDir = "$ProjectRoot\internal\telemetry\pb"
if (-not (Test-Path $PbOutDir)) {
    New-Item -ItemType Directory -Path $PbOutDir -Force | Out-Null
}

# 5. Compile Proto
Write-Host "Compiling telemetry.proto..." -ForegroundColor Cyan
& $ProtocExe --proto_path="$ProjectRoot\proto" --go_out="$ProjectRoot" --go_opt=module=monitor-server --go-grpc_out="$ProjectRoot" --go-grpc_opt=module=monitor-server "$ProjectRoot\proto\telemetry.proto"

if ($LASTEXITCODE -eq 0) {
    Write-Host "Telemetry gRPC protobuf compiled successfully!" -ForegroundColor Green
} else {
    Write-Error "Failed to compile protobuf. Exit code: $LASTEXITCODE"
}
