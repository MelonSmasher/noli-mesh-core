# Hosted Windows runners are elevated administrators, not desktop users.
# Run the entire native smoke as a disposable standard account: both sides of
# the owner-only IPC must use the same SID. Never relax the helper's token checks.
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$SmokeArgs)
$ErrorActionPreference = 'Stop'
$name = 'NoliSmoke' + [Guid]::NewGuid().ToString('N').Substring(0, 8)
$password = ConvertTo-SecureString ([Guid]::NewGuid().ToString('N') + '!aA9') -AsPlainText -Force
$root = (Resolve-Path "$PSScriptRoot/../..").Path
$python = (Get-Command python).Source
$scratch = Join-Path $env:SystemDrive $name
$user = New-LocalUser -Name $name -Password $password -AccountNeverExpires
try {
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user
    New-Item -ItemType Directory -Path $scratch | Out-Null
    & icacls $scratch /inheritance:r /grant:r "*$($user.SID.Value):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot grant smoke account its scratch directory' }
    & icacls $root /grant "*$($user.SID.Value):(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot grant smoke account read-only checkout access' }
    # Serialize arguments, rather than interpolating them into PowerShell code.
    $config = @{ python = $python; root = $root; scratch = $scratch; arguments = @($SmokeArgs) }
    $config | ConvertTo-Json | Set-Content "$scratch/config.json"
    @'
$ErrorActionPreference = 'Stop'
$c = Get-Content "$PSScriptRoot/config.json" -Raw | ConvertFrom-Json
$env:TEMP = $c.scratch
$env:TMP = $c.scratch
Set-Location $c.root
$arguments = @($c.arguments)
& $c.python "$($c.root)/scripts/release/smoke.py" @arguments
exit $LASTEXITCODE
'@ | Set-Content "$scratch/run.ps1"
    Start-Service seclogon
    $credential = [PSCredential]::new("$env:COMPUTERNAME\$name", $password)
    $process = Start-Process powershell.exe -Credential $credential -LoadUserProfile -Wait -PassThru -WorkingDirectory $scratch -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "$scratch/run.ps1") -RedirectStandardOutput "$scratch/stdout.log" -RedirectStandardError "$scratch/stderr.log"
    Get-Content "$scratch/stdout.log"
    Get-Content "$scratch/stderr.log"
    if ($process.ExitCode -ne 0) { throw "Standard-user smoke exited $($process.ExitCode)" }
} finally {
    & icacls $root /remove:g "*$($user.SID.Value)" | Out-Null
    Remove-LocalUser -Name $name
    Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
}
