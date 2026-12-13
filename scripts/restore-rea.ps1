# SPDX-License-Identifier: AGPL-3.0-only
# PowerShell 7.5+ on Windows. No npm lifecycle hooks or optional providers.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Destination,
    [Parameter(Mandatory)][string]$NodePath,
    [switch]$CheckOnly)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$lock=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'rea-runtime.lock.json')).Replace([string][char]13,'')
$lockSha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($lock)))
if($lockSha -cne '22D1986861F39037202A3BBC7C35F9D12600862BA30BC391103EB29DD6A79815'){throw 'Unexpected dependency lock'}
$packages=$lock | ConvertFrom-Json -DateKind String
if($packages.Count -ne 150 -or $packages[0].path -cne 'rea'){throw 'Incomplete runtime inventory'}
foreach($p in $packages){
    if($p.url -cnotmatch '^https://registry\.npmjs\.org/[@a-zA-Z0-9._/-]+\.tgz$' -or
       $p.path -cnotmatch '^rea(?:/node_modules/(?:@[\w.-]+/)?[\w.-]+)*$' -or
       $p.path.Split('/') -contains '..' -or $p.integrity -cnotmatch '^sha512-[a-zA-Z0-9+/]{86}==$'){throw 'Invalid package record'}
}
if(!$IsWindows -or ![IO.Path]::IsPathFullyQualified($NodePath) -or ![IO.Path]::IsPathFullyQualified($Destination)){
    throw 'Choose absolute Windows paths for a trusted Node executable and the runtime.'
}
$out=[IO.Path]::GetFullPath($Destination).TrimEnd('\')
if(Test-Path -LiteralPath $out){throw 'Choose a fresh runtime destination.'}
$node=Get-Item -LiteralPath $NodePath -Force
if($node.Name -ine 'node.exe' -or $node.Length -gt 135MB -or $node.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid Node binary'}
$nodeVersion=(& $NodePath --version)
if($LASTEXITCODE -ne 0 -or $nodeVersion -notmatch '^v24\.\d+\.\d+$' -or [version]$nodeVersion.Substring(1) -lt [version]'24.22.1'){throw 'Choose Node 24.22.1 or later in the 24.x line.'}
for($item=[IO.DirectoryInfo]::new((Split-Path $out));$null -ne $item;$item=$item.Parent){
    if($item.Exists -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Linked parent directories are not allowed'}
}
$payloadLimit=600MB
$fileLimit=16000
$transportLimit=64MB
function Assert-AssetLimit([long]$Size,[long]$Used,[int]$Files){
    if($Size -lt 0 -or $Size -gt ($payloadLimit-$Used) -or $Files -ge $fileLimit){throw 'Asset limit exceeded'}
}
foreach($case in @(@(1,$payloadLimit,0),@(0,0,$fileLimit),@(-1,0,0))){
    $blocked=$false
    try{Assert-AssetLimit $case[0] $case[1] $case[2]}catch{$blocked=$_.Exception.Message -eq 'Asset limit exceeded'}
    if(!$blocked){throw 'Asset limit self-check failed'}
}
Assert-AssetLimit 1 ($payloadLimit-1) ($fileLimit-1)
if($CheckOnly){[pscustomobject]@{node=$nodeVersion;lock=$lockSha;payloadLimit=$payloadLimit;fileLimit=$fileLimit;reservation=800MB};return}

function Get-Archive($Package){
    for($attempt=1;$attempt -le 3;$attempt++){
        $memory=[IO.MemoryStream]::new()
        try{
            $response=$http.GetAsync($Package.url,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            try{
                if([int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentLength -gt $transportLimit){throw 'Unexpected registry response'}
                $stream=$response.Content.ReadAsStream()
                $timer=[Threading.CancellationTokenSource]::new([TimeSpan]::FromMinutes(2))
                try{
                    while(($n=$stream.ReadAsync($buf,0,$buf.Length,$timer.Token).GetAwaiter().GetResult()) -ne 0){
                        if($n -gt $transportLimit-$memory.Length){throw 'Transport limit exceeded'}
                        $memory.Write($buf,0,$n)
                    }
                }finally{$stream.Dispose();$timer.Dispose()}
            }finally{$response.Dispose()}
            $memory.Position=0
            if(('sha512-'+[Convert]::ToBase64String([Security.Cryptography.SHA512]::HashData($memory))) -cne $Package.integrity){throw 'Checksum mismatch'}
            $memory.Position=0
            return $memory
        }catch{
            $memory.Dispose()
            if($attempt -eq 3 -or $_.Exception.Message -match 'Checksum|limit'){throw "Failed $($Package.path): $($_.Exception.Message)"}
            Start-Sleep -Seconds $attempt
        }
    }
}
$base=Join-Path $out 'engine'
$assets=[Collections.Generic.List[object]]::new()
$budget=@{used=0L;count=0}
$buf=[byte[]]::new(128KB)
function Add-Asset([string]$Relative,[long]$Length,[IO.Stream]$Source){
    Assert-AssetLimit $Length $budget.used $budget.count
    foreach($part in $Relative.Split('/')){
        if(!$part -or $part.EndsWith('.') -or $part.EndsWith(' ') -or $part.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
           $part -match '^(con|prn|aux|nul|com\d|lpt\d)(\.|$)'){throw 'Invalid runtime path'}
    }
    $file=[IO.Path]::GetFullPath((Join-Path $base $Relative))
    if(!$file.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unexpected package path'}
    $parent=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($file))
    if($parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Linked package directory'}
    $digest=[Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
    $sink=[IO.File]::Open($file,'CreateNew','Write','None')
    try{
        $left=$Length
        while($left -gt 0){
            $n=$Source.Read($buf,0,[int][Math]::Min([long]$buf.Length,$left))
            if(!$n){throw 'Incomplete file'}
            $digest.AppendData($buf,0,$n)
            $sink.Write($buf,0,$n)
            $left-=$n
        }
        $sha=[Convert]::ToHexString($digest.GetHashAndReset()).ToLowerInvariant()
    }finally{$sink.Dispose();$digest.Dispose()}
    $assets.Add([ordered]@{path=$Relative;bytes=$Length;sha256=$sha})
    $budget.used+=$Length
    $budget.count++
}
$handler=[Net.Http.SocketsHttpHandler]::new()
$handler.AllowAutoRedirect=$false
$http=[Net.Http.HttpClient]::new($handler)
$http.Timeout=[TimeSpan]::FromSeconds(45)
try{
    New-Item -Path $out -ItemType Directory -ErrorAction Stop | Out-Null
    $binary=[IO.File]::OpenRead($NodePath)
    try{Add-Asset 'runtime/node.exe' $binary.Length $binary}finally{$binary.Dispose()}
    $index=0
    foreach($p in $packages){
        $archive=Get-Archive $p
        $unzip=[IO.Compression.GZipStream]::new($archive,[IO.Compression.CompressionMode]::Decompress)
        $tar=[System.Formats.Tar.TarReader]::new($unzip)
        try{
            while($null -ne ($entry=$tar.GetNextEntry())){
                if($entry.EntryType -eq 'Directory'){continue}
                if($entry.EntryType -notin @('RegularFile','V7RegularFile') -or !$entry.Name.StartsWith('package/')){throw "Unsupported npm entry in $($p.path)"}
                $name=$entry.Name.Substring(8)
                if($p.path -ceq 'rea' -and $name -cnotmatch '^(?:dist/|scripts/(?:rea\.mjs$|lib/)|package\.json$|LICENSE|DISCLAIMER|THIRD_PARTY|licenses/|native/)'){continue}
                Add-Asset ($p.path+'/'+$name) $entry.Length $entry.DataStream
            }
        }finally{$tar.Dispose();$unzip.Dispose();$archive.Dispose()}
        $index++
        if($index -eq 1 -or $index%25 -eq 0){Write-Host "Verified packages $index/$($packages.Count), files $($budget.count), bytes $($budget.used)"}
    }
}finally{$http.Dispose()}
$meta=Get-Content -LiteralPath "$base/rea/package.json" -Raw | ConvertFrom-Json
if($meta.name -cne 'rea-agents' -or $meta.version -cne '6.8.0' -or !(Test-Path -LiteralPath "$base/rea/dist/mcp/main.js")){throw 'Incomplete REA distribution'}
$manifest=[ordered]@{schemaVersion=1;engine=@{name=$meta.name;version=$meta.version};nodeVersion=$nodeVersion;node='runtime/node.exe';entry='rea/scripts/rea.mjs';files=$assets.ToArray()}
$serialized=$manifest|ConvertTo-Json -Depth 8 -Compress
if([Text.Encoding]::UTF8.GetByteCount($serialized) -gt 4MB){throw 'Manifest exceeds host limit'}
$manifestPath=Join-Path $base 'engine-manifest.json'
[IO.File]::WriteAllText($manifestPath,$serialized)
$receipt=[ordered]@{schemaVersion=1;manifestSha256=(Get-FileHash -LiteralPath $manifestPath).Hash.ToLowerInvariant();node=$nodeVersion;packages=$packages.Count;files=$budget.count;bytes=$budget.used;lock=$lockSha}
[IO.File]::WriteAllText((Join-Path $out 'engine.lock.json'),($receipt|ConvertTo-Json))
$receipt | ConvertTo-Json -Compress
