param(
    [string]$Action = "all",
    [string]$GhidraDir = $env:GHIDRA_INSTALL_DIR
)

$ErrorActionPreference = "Stop"
$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if ($Action -eq "clean") {
    Remove-Item -Recurse -Force "$Repo\build", "$Repo\dist", "$Repo\lib" -ErrorAction SilentlyContinue
    Remove-Item -Force "$Repo\data\languages\vax.sla" -ErrorAction SilentlyContinue
    Write-Host "Cleaned build outputs."
    exit 0
}

if (-not $GhidraDir) {
    $candidates = @()
    $candidates += Get-ChildItem "$env:USERPROFILE\Downloads\ghidra_*" -Directory -ErrorAction SilentlyContinue
    $candidates += Get-ChildItem "$env:USERPROFILE\Downloads\ghidra_*\ghidra_*" -Directory -ErrorAction SilentlyContinue
    foreach ($c in $candidates) {
        if (Test-Path (Join-Path $c.FullName "Ghidra\application.properties")) {
            $GhidraDir = $c.FullName
            break
        }
    }
}

if (-not $GhidraDir -or -not (Test-Path "$GhidraDir\Ghidra\application.properties")) {
    Write-Error "GHIDRA_INSTALL_DIR is not set and no stock Ghidra installation was found."
    exit 1
}

$pkgVer = if ($env:VAX_NG_VERSION) { $env:VAX_NG_VERSION.TrimStart('v') } elseif (Test-Path "$Repo\VERSION") { (Get-Content "$Repo\VERSION" -Raw).Trim() } else { "2.0.0" }

$props = @{}
Get-Content "$GhidraDir\Ghidra\application.properties" | ForEach-Object {
    if ($_ -match '^([^#=]+)=(.*)$') {
        $props[$matches[1].Trim()] = $matches[2].Trim()
    }
}
$gver = $props["application.version"]
$jcomp = if ($props["application.java.compiler"]) { $props["application.java.compiler"] } else { "21" }
$jars = (Get-ChildItem "$GhidraDir\Ghidra" -Recurse -Filter "*.jar" | ForEach-Object { $_.FullName }) -join ";"

Write-Host "[ghidra-vax-ng v$pkgVer] Target Ghidra: $gver (Java --release $jcomp) @ $GhidraDir"

Write-Host "[1/4] Compiling SLEIGH (vax.slaspec -> vax.sla)..."
& java -cp $jars ghidra.pcodeCPort.slgh_compile.SleighCompile -u -y "$Repo\data\languages\vax.slaspec"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[2/4] Compiling Java Loaders (VMS .EXE & .OBJ), Analyzers & Exporters (--release $jcomp)..."
$cls = "$Repo\build\classes"
if (Test-Path $cls) { Remove-Item -Recurse -Force $cls }
New-Item -ItemType Directory -Force -Path $cls | Out-Null
$srcs = Get-ChildItem "$Repo\src\main\java\ghidravax\*.java" | ForEach-Object { $_.FullName }
& javac --release $jcomp -encoding UTF-8 -d $cls -cp $jars $srcs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

$jhome = (cmd /c "java -XshowSettings:properties -version 2>&1" | Select-String "java.home").ToString().Split("=")[1].Trim()
$jarExe = Join-Path $jhome "bin\jar.exe"
New-Item -ItemType Directory -Force -Path "$Repo\lib" | Out-Null
& $jarExe cf "$Repo\lib\ghidra-vax-ng.jar" -C $cls .
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[3/4] Packaging installable Ghidra extension ZIP..."
$stage = "$Repo\build\stage\ghidra-vax-ng"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Force -Path "$stage\lib", "$stage\data\languages", "$stage\data\manuals", "$stage\ghidra_scripts", "$stage\tools" | Out-Null
Copy-Item "$Repo\lib\ghidra-vax-ng.jar" "$stage\lib\"
Copy-Item "$Repo\data\languages\*" "$stage\data\languages\"
Copy-Item "$Repo\data\manuals\*" "$stage\data\manuals\"
Copy-Item "$Repo\ghidra_scripts\*" "$stage\ghidra_scripts\"
Copy-Item "$Repo\tools\*" "$stage\tools\"
Copy-Item "$Repo\Module.manifest", "$Repo\README.md", "$Repo\LICENSE", "$Repo\VERSION" "$stage\"
(Get-Content "$Repo\extension.properties") -replace '@extname@','ghidra-vax-ng' -replace '@extversion@',$gver -replace '@pkgversion@',$pkgVer | Set-Content "$stage\extension.properties"

New-Item -ItemType Directory -Force -Path "$Repo\dist" | Out-Null
$zip = "$Repo\dist\ghidra-vax-ng-v${pkgVer}-ghidra-${gver}.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path $stage -DestinationPath $zip
$hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
"$hash  $(Split-Path -Leaf $zip)" | Set-Content -Encoding ASCII "$Repo\dist\SHA256SUMS.txt"
Write-Host "Packaged: $zip (SHA256: $hash)"

if ($Action -eq "install") {
    $extDir = "$GhidraDir\Ghidra\Extensions\ghidra-vax-ng"
    if (Test-Path $extDir) { Remove-Item -Recurse -Force $extDir }
    Copy-Item -Recurse -Force $stage $extDir
    Write-Host "Installed to: $extDir"
}

Write-Host "[4/4] Running self-contained VAX unit tests (SLEIGH + VMS .OBJ + VMS .EXE)..."
$tcls = "$Repo\build\test-classes"
if (Test-Path $tcls) { Remove-Item -Recurse -Force $tcls }
New-Item -ItemType Directory -Force -Path $tcls | Out-Null
& javac --release $jcomp -encoding UTF-8 -d $tcls -cp "$Repo\lib\ghidra-vax-ng.jar;$jars" "$Repo\tests\VaxSelfContainedTest.java"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& java -cp "$tcls;$Repo\lib\ghidra-vax-ng.jar;$jars" VaxSelfContainedTest "$Repo\data\languages\VAX.ldefs"
exit $LASTEXITCODE
