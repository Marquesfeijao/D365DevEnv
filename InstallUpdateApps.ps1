<#
.SYNOPSIS
    Installs and updates essential applications, PowerShell modules, Visual Studio extensions, and supporting tools for D365DevEnv.
.DESCRIPTION
    This script automates the setup and update process for a D365 development environment. It performs:
      - Directory and log initialization
      - Stopping main processes and services
      - Installation and update of PowerShell modules
      - Visual Studio update and extension installation
      - Addin installation and configuration
      - Installation of supporting software and VSCode extensions
    The script is step-driven via the $SetStepNumber parameter, allowing granular execution of setup stages.
.PARAMETER SetStepNumber
    The step number to execute (9-12). Defaults to 9 if not specified.
.NOTES
    Author: Marquesfeijao
    Repository: D365DevEnv
    Last updated: July 2025
.EXAMPLE
    Run this script in PowerShell to perform all setup steps:
        pwsh.exe -NoProfile -File InstallUpdateApps.ps1
    Run a specific step:
        pwsh.exe -NoProfile -File InstallUpdateApps.ps1 -SetStepNumber 10
#>
[CmdletBinding()]
Param
(
    [Parameter(Mandatory=$false)]
    [int]$SetStepNumber = 0,

    [Parameter(Mandatory=$false)]
    [string]$RunTimestamp = (Get-Date -Format "yyyyMMdd_HHmmss")
)
#region Variables
$CurrentPath    = $PSScriptRoot

if ([string]::IsNullOrEmpty($RunTimestamp)) {
    $RunTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
}
$FileName       = "taskLog_$RunTimestamp.txt"
$LogPath        = Join-Path $CurrentPath "Logs"
$AddinPath      = Join-Path $CurrentPath "Addin"
$DeployPackages = Join-Path $CurrentPath "DeployablePackages"

$StartStopServices = (Join-Path $CurrentPath "StartStopServices.ps1")
Import-Module (Join-Path $PSScriptRoot "Modules\Set-ScheduledTask.psm1") -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot "Modules\Write-Log.psm1") -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot "Modules\Invoke-SetupStep.psm1") -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot "Modules\Invoke-WithRetry.psm1") -DisableNameChecking
Import-Module (Join-Path $PSScriptRoot "Modules\Install-OrUpdateModule.psm1") -DisableNameChecking
#endRegion

#region Set up script
try {
    Initialize-WorkDirectory -Path $LogPath

    if (!(Test-Path "$LogPath\$FileName")) {
        New-Item -Path "$LogPath\$FileName" -ItemType File -Force | Out-Null
    }

    Initialize-WorkDirectory -Path $AddinPath -ClearIfExists
    Initialize-WorkDirectory -Path $DeployPackages
}
catch {
    Write-Host "Failed to initialize working directories: $($_.Exception.Message)"
    Exit 3
}

Set-TlsSecurityProtocol

$SetStepNumber = Confirm-StepNumber -RequestedStep $SetStepNumber -DefaultStep 9 -MinStep 9 -MaxStep 12
#endRegion

#region Functions
<#
.SYNOPSIS
    Stops common browser and Visual Studio processes if they are running.

.DESCRIPTION
    Iterates over a fixed list of process names (chrome, firefox, iexplore, msedge, opera,
    devenv) and force-stops any that are currently running, so they don't lock files or hold
    ports needed by the subsequent install/update steps.

.EXAMPLE
    Stop-MainProcesses
#>
function Stop-MainProcesses {
    Process {
        Write-Host""
        Write-Host "Stopping main processes if running..." -ForegroundColor Green
        $MainProcesses = @("chrome", "firefox", "iexplore", "msedge", "opera", "devenv")

        $MainProcesses | ForEach-Object {
            if ((Get-Process -Name $_ -ErrorAction Ignore)) {
                Stop-Process -Name $_ -PassThru -ErrorAction Ignore -Force
            }
        }
    }
}

<#
.SYNOPSIS
    Downloads a Visual Studio Marketplace extension and installs it into a local VS install.

.DESCRIPTION
    Looks up the given Visual Studio version's install directory, scrapes the extension's
    Marketplace page for its VSIX download link, downloads the VSIX to a temporary file, runs
    VSIXInstaller against it in quiet mode, and deletes the temporary file afterward. Only
    proceeds if the resolved VS install directory exists on disk.

.PARAMETER Version
    The Visual Studio version to install the extension into. Currently only "2022" is accepted.

.PARAMETER PackageName
    The Marketplace item name of the extension to install (the itemName query value from its
    Marketplace URL).

.EXAMPLE
    Invoke-VSInstallExtension -Version 2022 -PackageName "SomePublisher.SomeExtension"
#>
function Invoke-VSInstallExtension {
    param (
        [Parameter(Position=1)][ValidateSet('2022')][System.String]$Version,
        [Parameter(Mandatory = $true)][string]$PackageName
    )

    Process {
        $ErrorActionPreference = "Stop"

        $baseProtocol	= "https:"
        $baseHostName	= "marketplace.visualstudio.com"
        $Uri			= "$($baseProtocol)//$($baseHostName)/items?itemName=$($PackageName)"
        $VsixLocation	= "$($env:Temp)\$([guid]::NewGuid()).vsix"

        switch ($Version) {
            '2019' {
                $VSInstallDir = "C:\Program Files (x86)\Microsoft Visual Studio\Installer\resources\app\ServiceHub\Services\Microsoft.VisualStudio.Setup.Service"
            }
            '2022' {
                $VSInstallDir = "C:\Program Files\Microsoft Visual Studio\2022\Professional\Common7\IDE\"
            }
        }

        if ((test-path $VSInstallDir)) {

            Write-Host "Grabbing VSIX extension at $($Uri)" -ForegroundColor Magenta
            $HTML = Invoke-WebRequest -Uri $Uri -UseBasicParsing -SessionVariable session

            Write-Host "Attempting to download $($PackageName)" -ForegroundColor Magenta
            $anchor = $HTML.Links |
            Where-Object { $_.class -eq "install-button-container install-btn" } |
            Select-Object -ExpandProperty href

            $href = "$($baseProtocol)//$($baseHostName)$($anchor)"
            Invoke-WebRequest $href -OutFile $VsixLocation -WebSession $session

            if (-Not (Test-Path $VsixLocation)) {
                throw "Downloaded VSIX file could not be located for $($PackageName)"
            }

            Write-Host "- VSInstallDir  : $($VSInstallDir)"
            Write-Host "- VsixLocation  : $($VsixLocation)"
            Write-Host "- Installing    : $($PackageName)..."
            Start-Process -Filepath "$($VSInstallDir)\VSIXInstaller" -ArgumentList "/q /a $($VsixLocation)" -Wait

            Write-Host "Cleanup..."
            Remove-Item $VsixLocation -Force -Confirm:$false
        }
    }
}

<#
.SYNOPSIS
    Downloads and installs the latest TRUDUtilsD365 add-in release into Visual Studio.

.DESCRIPTION
    Determines the latest GitHub release tag for the TrudAX/TRUDUtilsD365 repo, downloads its
    installer and DLL/PDB assets into $AddinPath, unblocks them, and launches InstallToVS.exe
    elevated to register the add-in with Visual Studio.

.EXAMPLE
    Install-Addin

.NOTES
    Requires network access to api.github.com and github.com, and elevation (UAC prompt) to run
    the installer.
#>
function Install-Addin {
    Process {
        try{
            Set-Location $AddinPath
            $repo = @("TrudAX/TRUDUtilsD365")
    
            $repo | ForEach-Object {
                $releases   = "https://api.github.com/repos/$_/releases"
    
                Write-Host ""
                Write-Host "Determining latest release for repo $_" -ForegroundColor Green
                $tag = (Invoke-WebRequest -Uri $releases -UseBasicParsing | ConvertFrom-Json)[0].tag_name
    
                $files = @("InstallToVS.exe", "TRUDUtilsD365.dll", "TRUDUtilsD365.pdb")
    
                Write-Host ""
                Write-Host "Downloading files for repo $_" -ForegroundColor Cyan
    
                foreach ($file in $files) {
                    $download = "https://github.com/$_/releases/download/$tag/$file"
                    Invoke-WebRequest $download -OutFile (join-path $AddinPath $file)
                    Unblock-File (join-path $AddinPath $file)
                }
    
                Start-Process -FilePath (Join-Path $AddinPath "InstallToVS.exe") -Verb runAs
            }

            Set-Location $CurrentPath
        }
        catch {
            Write-Host "Failed to install addin: $($_.Exception.Message)" -ForegroundColor Red
            Set-Location $CurrentPath
        }
    }
}
#endRegion

Write-Host ""
Write-Host "Initializing script" -ForegroundColor Green
#region Initialize script
pwsh.exe -NoProfile -File $StartStopServices -ServiceStatus "Stop"
Stop-MainProcesses
#endRegion

Write-Host ""
Write-Host ":: Executing step: 9" -ForegroundColor Green
Write-Host "-------------------------------------------------" -ForegroundColor Green
#region Install PowerShell modules
if ($SetStepNumber -eq 9) {
    $SetStepNumber = Invoke-SetupStep -StepNumber $SetStepNumber -StepName "Install PowerShell modules" -LogPath $LogPath -FileName $FileName -Action {
        Write-Host ""
        Write-Host ": Install PowerShell modules" -ForegroundColor Cyan
        
        $Module2Service = @('Az','dbatools','d365fo.tools','SqlServer')

        foreach ($mod in $Module2Service) {
            try {
                Write-Host "* Installing module: $mod" -ForegroundColor DarkYellow

                Install-OrUpdateModule -Name $mod -Import
            } catch {
                Write-Warning "Failed to process module $mod $($_.Exception.Message)"
            }
        }
    }

    $SetStepNumber = 10
}
#endRegion
Write-Host "-------------------------------------------------" -ForegroundColor Green
Write-Host ":: The step 9 is completed" -ForegroundColor Green

Write-Host ""
Write-Host ":: Executing step: 10" -ForegroundColor Green
Write-Host "-------------------------------------------------" -ForegroundColor Green
#region Install Apps and VSCode Extensions
if ($SetStepNumber -eq 10) {
    $SetStepNumber = Invoke-SetupStep -StepNumber $SetStepNumber -StepName "Install Apps and VSCode Extensions" -LogPath $LogPath -FileName $FileName -Action {
        #region Install Chocolatey apps
        Write-Host ""
        Write-Host ": Install Apps using chocolatey" -ForegroundColor Cyan

        $ChocolateyApps = @("7zip"
                            ,"adobereader"
                            ,"azure-cli"
                            ,"azurepowershell"
                            ,"dotnetcore"
                            ,"fiddler"
                            ,"git.install"
                            ,"googlechrome"
                            ,"notepadplusplus.install"
                            ,"powertoys"
                            ,"p4merge"
                            ,"postman"
                            ,"sysinternals"
                            ,"vscode"
                            ,"winmerge"
                            ,"WinDirStat"
                            ,"winrar")

        $ChocolateyApps | ForEach-Object {
            try {
                Write-Host ""
                Write-Host "* Installing: $_" -ForegroundColor DarkYellow

                Install-D365SupportingSoftware -Name $_ -ErrorAction Ignore
            }
            catch {
                Write-Warning "Failed to install supporting software: $($_.Exception.Message)"
            }
        }
        #endregion

        Write-Log -Level StepComplete -StepNum $SetStepNumber -Message "Install Apps and VSCode Extensions" -LogPath $LogPath -FileName $FileName
        Set-ScheduledTask -TaskName "D365DevEnv-RefreshInstalledAndUpdatedApps" -StepNumber ($SetStepNumber + 1) -Description "Restart machine after installation of apps" -ScriptToRun "InstallUpdateApps.ps1" -RunTimestamp $RunTimestamp
        Exit 0
    }

    $SetStepNumber = 11
}
#endRegion
Write-Host "-------------------------------------------------" -ForegroundColor Green
Write-Host ":: The step 10 is completed" -ForegroundColor Green

Write-Host ""
Write-Host "The installation setup is completed. Press any key to exit." -ForegroundColor Green

Wait-ForKeyPress
