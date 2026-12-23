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
    throw 'Use 64-bit Windows PowerShell for the standalone collector.'
}

. (Join-Path $PSScriptRoot 'Test-KernelFileSchema.ps1')

Test-KernelFileSchema

if (-not ('ParanoidPlus.Etw.ShadowCopyEtw' -as [type])) {
    Add-Type -Path (Join-Path $PSScriptRoot 'ShadowCopyEtw.cs')
}

if ($SelfTest) {
    [ParanoidPlus.Etw.ShadowCopyEtw]::SelfTest()
    return
}

[ParanoidPlus.Etw.ShadowCopyEtw]::Run($DurationSeconds, $MarkerName)
