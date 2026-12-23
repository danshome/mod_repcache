# -Hosting runs only the hosting of stores, which CI runs as a job of its own.
param([switch]$Hosting)
$ErrorActionPreference = 'Stop'
$env:PATH = "C:\Apache24\bin;$env:PATH"
function Invoke-Checked([string]$File, [string[]]$Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File failed" }
}
if ($Hosting) {
    # The store owner in Apache with a stand-in for the node. A build of its own: none of it is packaged,
    # and dist-hosting is in neither the checksums nor the uploaded files. Every case in Release; in Debug,
    # which has another C runtime than Apache, the cases about the workers, reloads and the operator.
    $debugCases = 'config_test,without_stores,closed_gate,gate,single_process,one_owner,keeps_copy,operator,module_removed'
    # The pipe test needs processes of two other accounts: one that is not an administrator, and one in
    # the administrators group, which the test starts without that group in force. The accounts are made
    # for this run and removed at its end, also on failure. Their passwords are made here, are never
    # shown, and reach only the environment of the one test run that uses them.
    $computer = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
    $suffix = [Guid]::NewGuid().ToString('N').Substring(0, 8)
    $names = [ordered]@{ OTHER = "ropipe$suffix"; ADMIN = "ropipa$suffix" }
    $secrets = @{}
    $made = [Collections.Generic.List[string]]::new()
    try {
        foreach ($role in $names.Keys) {
            $bytes = [byte[]]::new(24)
            [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
            $secrets[$role] = [Convert]::ToBase64String($bytes) + 'aA1!'
            $account = $computer.Create('User', $names[$role])
            $account.SetPassword($secrets[$role])
            $account.SetInfo()
            $made.Add($names[$role])
            Write-Output "made the local account $($names[$role]) for the pipe test"
        }
        # The group by its well-known SID, whatever this system calls it.
        $admins = ([Security.Principal.SecurityIdentifier]'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
        ([ADSI]"WinNT://$env:COMPUTERNAME/$admins,group").Add("WinNT://$env:COMPUTERNAME/$($names.ADMIN),user")
        Write-Output "put $($names.ADMIN) in the group $admins"
        Invoke-Checked cmake @('-S','.','-B','build/hosting','-A','x64','-DCMAKE_PREFIX_PATH=C:/Apache24','-DREPCACHE_STAND_IN=ON','-DBUILD_PEER=ON')
        foreach ($config in 'Release','Debug') {
            Invoke-Checked cmake @('--build','build/hosting','--config',$config)
            Invoke-Checked ctest @('--test-dir','build/hosting','-C',$config,'-R','rs_owner','-E','^rs_owner_pipe$','--output-on-failure','--no-tests=error')
            # Each account runs the test program from its folder in the build; the administrator does so
            # without its group, so it needs a grant of its own as well.
            foreach ($name in $names.Values) {
                Invoke-Checked icacls @("build/hosting/$config",'/grant',"${name}:RX",'/Q')
                Invoke-Checked icacls @("build/hosting/$config/check_ro_pipe.exe",'/grant',"${name}:RX",'/Q')
            }
            $start = [Diagnostics.ProcessStartInfo]::new((Get-Command ctest).Source)
            foreach ($a in @('--test-dir','build/hosting','-C',$config,'-R','^rs_owner_pipe$','--output-on-failure','--no-tests=error')) {
                $start.ArgumentList.Add($a)
            }
            $start.UseShellExecute = $false
            foreach ($role in $names.Keys) {
                $start.Environment["RO_PIPE_${role}_USER"] = $names[$role]
                $start.Environment["RO_PIPE_${role}_PASSWORD"] = $secrets[$role]
            }
            $run = [Diagnostics.Process]::Start($start)
            $run.WaitForExit()
            if ($run.ExitCode -ne 0) { throw 'ctest rs_owner_pipe failed' }
            Invoke-Checked cmake @('--install','build/hosting','--config',$config,'--prefix',"dist-hosting/$config")
            $arguments = @('-B','tests/hosting.py','C:\Apache24\bin\httpd.exe','C:\Apache24\modules',"dist-hosting/$config")
            if ($config -eq 'Debug') { $arguments += @('--only',$debugCases) }
            Invoke-Checked python $arguments
        }
    } finally {
        $secrets.Clear()
        foreach ($name in $made) {
            # One that cannot be removed does not keep the other.
            try {
                $computer.Delete('User', $name)
                Write-Output "removed the local account $name"
            } catch {
                Write-Warning "the local account $name was not removed: $_"
            }
        }
    }
    return
}
Invoke-Checked cmake @('-S','.','-B','build','-A','x64','-DCMAKE_PREFIX_PATH=C:/Apache24')
foreach ($config in 'Release','Debug') {
    Invoke-Checked cmake @('--build','build','--config',$config)
    Invoke-Checked ctest @('--test-dir','build','-C',$config,'--output-on-failure')
    Invoke-Checked cmake @('--install','build','--config',$config,'--prefix',"dist/$config")
    Invoke-Checked python @('tests/httpd.py','C:\Apache24\bin\httpd.exe','C:\Apache24\modules',"dist/$config")
    Invoke-Checked python @('tests/httpd.py','C:\Apache24\bin\httpd.exe','C:\Apache24\modules',"dist/$config",'--security')
    Invoke-Checked python @('-B','tests/pairing.py',"dist/$config/bin/repcache-pair.exe")
    Invoke-Checked python @('-B','tests/cluster.py','C:\Apache24\bin\httpd.exe','C:\Apache24\modules',"dist/$config",'--security')
    Invoke-Checked python @('-B','tests/maps.py','C:\Apache24\bin\httpd.exe','C:\Apache24\modules',"dist/$config",'--security')
}
Copy-Item LICENSE,NOTICE,README.md,SECURITY.md dist/
Get-ChildItem dist -Recurse -File | Get-FileHash | ForEach-Object {
    "$($_.Hash)  $([IO.Path]::GetRelativePath((Resolve-Path dist).Path, $_.Path).Replace('\','/'))"
} | Set-Content checksums
Move-Item -Force checksums dist/SHA256SUMS.txt
