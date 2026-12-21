$ErrorActionPreference = 'Stop'
$env:PATH = "C:\Apache24\bin;$env:PATH"
function Invoke-Checked([string]$File, [string[]]$Arguments) {
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$File failed" }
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
# The store owner with a stand-in for the node. A build of its own: none of it is packaged.
Invoke-Checked cmake @('-S','.','-B','build/hosting','-A','x64','-DCMAKE_PREFIX_PATH=C:/Apache24','-DREPCACHE_STAND_IN=ON','-DBUILD_HTTPD=OFF','-DBUILD_PEER=ON')
foreach ($config in 'Release','Debug') {
    Invoke-Checked cmake @('--build','build/hosting','--config',$config)
    Invoke-Checked ctest @('--test-dir','build/hosting','-C',$config,'-R','rs_owner','--output-on-failure','--no-tests=error')
}
Copy-Item LICENSE,NOTICE,README.md,SECURITY.md dist/
Get-ChildItem dist -Recurse -File | Get-FileHash | ForEach-Object {
    "$($_.Hash)  $([IO.Path]::GetRelativePath((Resolve-Path dist).Path, $_.Path).Replace('\','/'))"
} | Set-Content checksums
Move-Item -Force checksums dist/SHA256SUMS.txt
