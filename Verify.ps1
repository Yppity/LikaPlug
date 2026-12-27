#requires -Version 7.4
$ErrorActionPreference='Stop'
$key=[Convert]::FromBase64String((Get-Content -Raw public.spki))
if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($key)) -cne '3ACE1EFDCB4534D5BA18006F4F079BA867A8DA367FA8107E35E7699A8255D0F6'){throw 'Unknown signing key'}
$manifest=Get-Content -Raw stable.json|ConvertFrom-Json
$payload=[Convert]::FromBase64String($manifest.Payload)
$ec=[Security.Cryptography.ECDsa]::Create()
$read=0
$ec.ImportSubjectPublicKeyInfo($key,[ref]$read)
if(!$ec.VerifyData($payload,[Convert]::FromBase64String($manifest.Signature),[Security.Cryptography.HashAlgorithmName]::SHA256)){throw 'Signature rejected'}
$ec.Dispose()
$r=[Text.Encoding]::UTF8.GetString($payload)|ConvertFrom-Json
if((Get-FileHash Setup.exe).Hash -cne $r.SetupSHA256){throw "Setup rejected"}
$zip=Get-Item LikaPlug-win-x64.zip
if($r.Repository -cne 'Yppity/LikaPlug' -or $r.Channel -cne 'stable' -or $r.Version -cne '1.0.1' -or $zip.Length -ne $r.Bytes -or (Get-FileHash $zip).Hash -cne $r.SHA256){throw 'Release rejected'}
"Verified Lika Plug $($r.Version) $($r.SHA256)"

