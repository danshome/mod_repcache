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
    Invoke-Checked cmake @('-S','.','-B','build/hosting','-A','x64','-DCMAKE_PREFIX_PATH=C:/Apache24','-DREPCACHE_STAND_IN=ON','-DBUILD_PEER=ON')
    foreach ($config in 'Release','Debug') {
        Invoke-Checked cmake @('--build','build/hosting','--config',$config)
        Invoke-Checked ctest @('--test-dir','build/hosting','-C',$config,'-R','rs_owner','--output-on-failure','--no-tests=error')
        Invoke-Checked cmake @('--install','build/hosting','--config',$config,'--prefix',"dist-hosting/$config")
        $arguments = @('-B','tests/hosting.py','C:\Apache24\bin\httpd.exe','C:\Apache24\modules',"dist-hosting/$config")
        if ($config -eq 'Debug') { $arguments += @('--only',$debugCases) }
        Invoke-Checked python $arguments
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
