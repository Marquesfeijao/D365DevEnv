<#
.SYNOPSIS
    Scratch script for exercising Install-Addin in isolation, outside the InstallUpdateApps flow.

.DESCRIPTION
    Defines a standalone copy of the Install-Addin function (see InstallUpdateApps.ps1) and
    invokes it immediately, so the TRUDUtilsD365 add-in download/install logic can be tested
    without running the full step-driven InstallUpdateApps.ps1 script.

.NOTES
    Not part of the numbered provisioning step sequence; run manually for ad hoc testing only.
#>
$CurrentPath    = $PSScriptRoot
$FileName       = "taskLog.txt"
$LogPath        = Join-Path $CurrentPath "Logs"
$AddinPath      = Join-Path $CurrentPath "Addin"
$DeployPackages = Join-Path $CurrentPath "DeployablePackages"


#$regPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
#Set-ItemProperty -Path $regPath -Name "HideFileExt" -Value 0 -Force
#Set-ItemProperty -Path $regPath -Name "AutoCheckSelect" -Value 1 -Force
#Set-ItemProperty -Path $regPath -Name "ShowLibraries" -Value 1 -Force
#Set-ItemProperty -Path $regPath -Name "NavPaneExpandToCurrentFolder" -Value 1 -Force
#Set-ItemProperty -Path $regPath -Name "TaskbarSmallIcons" -Value 1 -Force
#
#Stop-Process -Name explorer -Force
#Start-Process explorer

#try {
#    $newDriveName   = "Nostromo"
#    $cDrive         = Get-Volume -DriveLetter C -ErrorAction SilentlyContinue
#
#    if ($cDrive) {
#        Write-Host "* Renaming C: drive to '$newDriveName'" -ForegroundColor DarkYellow
#        Set-Volume -DriveLetter C -NewFileSystemLabel $newDriveName -ErrorAction Stop
#    }
#    else {
#        Write-Warning "C: drive not found. Skipping rename."
#    }
#}
#catch {
#    Write-Warning "Failed to rename C: drive: $($_.Exception.Message)"
#}
# Install-OrUpdateModule -Name PowerShellGet
# Install-OrUpdateModule -Name PackageManagement
# Update-Help -Force -ErrorAction SilentlyContinue

        $VSInstallExtensions = @('AmichaiMantinband.amikodark'
                                ,'cpmcgrath.Codealignment'
                                ,'deadlydog.DiffAllFilesforVS2022'
                                ,'dliedke.ClaudeCodeExtension'
                                ,'DrHerbie.Pomodoro2022'
                                ,'EWoodruff.VisualStudioSpellCheckerVS2022andLater'
                                ,'github-copilot-azure.GitHubCopilotForAzure2022'
                                ,'HolanJan.TFSSourceControlExplorerExtension-2022'
                                ,'HuameiSoftTools.HMT20'
                                ,'idex.vsthemepack'
                                ,'jefferson-pires.VisualChatGPTStudio'
                                ,'KenCross.VSHistory2022'
                                ,'KingswaySoft.SSISIntegrationToolkitforMicrosoftDynamics365'
                                ,'KristofferHopland.MonokaiTheme'
                                ,'MadsKristensen.ClearMEFComponentCache'
                                ,'MadsKristensen.ExtensibilityEssentials2022'
                                ,'MadsKristensen.ExtensibilityItemTemplates2022'
                                ,'MadsKristensen.ExtensibilityMargin'
                                ,'MadsKristensen.ImageManifestTools64'
                                ,'MadsKristensen.insertguid'
                                ,'MadsKristensen.KnownMonikersExplorer2022'
                                ,'MadsKristensen.OpeninVisualStudioCode'
                                ,'MadsKristensen.PkgdefLanguage'
                                ,'MadsKristensen.TrailingWhitespace64'
                                ,'MadsKristensen.VSCodeThemeConverter'
                                ,'MadsKristensen.VsctIntelliSense2022'
                                ,'MadsKristensen.VsixSynchronizer64'
                                ,'MadsKristensen.VSThemeColors2022'
                                ,'MadsKristensen.WinterIsComing'
                                ,'marketplace.ODataConnectedService2022'
                                ,'microsoft-IsvExpTools.PowerPlatformToolsVS2022'
                                ,'NikolayBalakin.Outputenhancer'
                                ,'ProBITools.MicrosoftRdlcReportDesignerforVisualStudio2022'
                                ,'ProjectReunion.MicrosoftSingleProjectMSIXPackagingToolsDev17'
                                ,'RamiAbughazaleh.TFSSourceControlExplorerExtension-2026'
                                ,'SharpDevelopTeam.ILSpy2022'
                                ,'ShemeerNS.ShemeerNSExportErrorListX64'
                                ,'sourcegraph.cody-vs'
                                ,'TeamXavalon.XAMLStyler2022'
                                ,'unthrottled.dokithemevisualstudio'
                                ,'ViktarKarpach.DebugAttachManager2022'
                                ,'VisualStudioClient.MicrosoftVisualStudio2022InstallerProjects'
                                ,'Zhenkas.LocateInTFS'
        )

        $OneOf = 1
        $TotalExtension = $VSInstallExtensions.Count

        $VSInstallExtensions | ForEach-Object {
            try {
                Write-Host "* Installing extension $OneOf/$TotalExtension name: $_" -ForegroundColor DarkYellow

                # Invoke-WithRetry -OperationName "VS extension $_ install" -LogPath $LogPath -FileName $FileName -ScriptBlock {
                    # Invoke-VSInstallExtension -Version 2022 -PackageName $_
                # }

                Write-Host "* Installation of $_ complete!" -ForegroundColor DarkYellow
                Write-Host ""

                $OneOf++
            }
            catch {
                Write-Warning "Failed to install extension $_ : $($_.Exception.Message)"
                Write-Host ""
            }
        }