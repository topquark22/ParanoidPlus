#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [ValidateRange(1,600)] [int] $DurationSeconds = 60,
    [string] $MarkerName = '',
    [switch] $SelfTest
)

$ErrorActionPreference = 'Stop'

if (-not [Environment]::Is64BitProcess) {
    throw 'Use 64-bit Windows PowerShell for this prototype.'
}

# Check the local manifest before trusting the fast, version-specific decoder.
# Only the prefix actually consumed by the decoder must match; no event payloads are read.
function Test-KernelFileSchema {
    $prefixes = @{
        '10:0' = 'FileKey:Pointer,FileName:UnicodeString'
        '11:0' = 'FileKey:Pointer,FileName:UnicodeString'
        '12:0' = 'Irp:Pointer,ThreadId:Pointer,FileObject:Pointer,CreateOptions:UInt32,CreateAttributes:UInt32,ShareAccess:UInt32,FileName:UnicodeString'
        '12:1' = 'Irp:Pointer,FileObject:Pointer,IssuingThreadId:UInt32,CreateOptions:UInt32,CreateAttributes:UInt32,ShareAccess:UInt32,FileName:UnicodeString'
        '13:0' = 'Irp:Pointer,ThreadId:Pointer,FileObject:Pointer'
        '13:1' = 'Irp:Pointer,FileObject:Pointer'
        '14:0' = 'Irp:Pointer,ThreadId:Pointer,FileObject:Pointer'
        '14:1' = 'Irp:Pointer,FileObject:Pointer'
        '15:0' = 'ByteOffset:UInt64,Irp:Pointer,ThreadId:Pointer,FileObject:Pointer,FileKey:Pointer,IOSize:UInt32'
        '15:1' = 'ByteOffset:UInt64,Irp:Pointer,FileObject:Pointer,FileKey:Pointer,IssuingThreadId:UInt32,IOSize:UInt32'
        '24:0' = 'Irp:Pointer,ExtraInformation:Pointer,Status:UInt32'
    }
    foreach ($id in ((16..23) + @(25))) {
        foreach ($version in 0,1) {
            $prefixes["${id}:$version"] = if ($id -eq 16) { 'ByteOffset:UInt64,Irp:Pointer' } else { 'Irp:Pointer' }
        }
    }
    $provider = Get-WinEvent -ListProvider 'Microsoft-Windows-Kernel-File'
    if ($provider.Id -ne [guid]'EDD08927-9CC4-4E65-B970-C2560FB5C289') {
        throw 'Unexpected Kernel-File provider GUID.'
    }
    $events = $provider.Events |
        Where-Object { $_.Id -ge 10 -and $_.Id -le 25 }
    foreach ($required in 10,11,12,14,15,24) {
        if ($events.Id -notcontains $required) { throw "Missing required Kernel-File event $required." }
    }
    foreach ($event in $events) {
        $key = "$($event.Id):$($event.Version)"
        if (-not $prefixes.ContainsKey($key)) { throw "Unexpected Kernel-File event schema $key." }
        $template = [xml]$event.Template
        $fields = @($template.SelectNodes("//*[local-name()='data']") | ForEach-Object {
            $_.GetAttribute('name') + ':' + ($_.GetAttribute('inType') -replace '^win:', '')
        })
        $expected = $prefixes[$key].Split(',')
        if ($fields.Count -lt $expected.Count -or ($fields[0..($expected.Count - 1)] -join ',') -ne $prefixes[$key]) {
            throw "Unexpected Kernel-File layout for event ${key}. Observed: $($fields -join ', ')"
        }
    }
    Write-Host 'SCHEMA PASS: local Kernel-File event layouts match the decoder.'
}

Test-KernelFileSchema

if (-not ('ParanoidPlus.Experimental.ShadowCopyEtw' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'ShadowCopyEtw.cs')
}

if ($SelfTest) {
    [ParanoidPlus.Experimental.ShadowCopyEtw]::SelfTest()
    return
}

[ParanoidPlus.Experimental.ShadowCopyEtw]::Run($DurationSeconds, $MarkerName)
