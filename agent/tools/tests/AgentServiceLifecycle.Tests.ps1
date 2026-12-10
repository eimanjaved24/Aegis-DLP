<#
  Pester 3.4 tests (the version shipped with Windows PowerShell 5.1) for
  agent/tools/AgentServiceLifecycle.ps1 and install.ps1's rollback path.

  Every side effect is mocked: sc.exe (Invoke-ScExe), the service cmdlets
  and the marker files. Nothing here touches a real service or
  %ProgramData%\EndpointDLP, and no elevation is needed.

    Invoke-Pester -Script agent\tools\tests\AgentServiceLifecycle.Tests.ps1
#>

$toolsDir = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
. (Join-Path $toolsDir 'AgentServiceLifecycle.ps1')

$svcName = 'EndpointDLPAgentTest'
function New-FakeService([string]$Status) { [pscustomobject]@{ Name = $svcName; Status = $Status } }

# Common mocks: markers and service cmdlets never touch the machine.
function Set-LifecycleMocks {
    Mock Write-AgentMarker { }
    Mock Remove-AgentMarker { }
    Mock Stop-Service { }
    Mock Start-Service { }
    Mock Wait-AgentServiceStatus { $true }
}

Describe 'Get-ScEmptyValue' {
    Context 'passes the two quote characters literally under Windows PowerShell 5.1 (legacy argument passing)' { It 'passes the two quote characters literally under Windows PowerShell 5.1 (legacy argument passing)' {
        if ($PSVersionTable.PSVersion.Major -ge 7) { return }
        Get-ScEmptyValue | Should Be '""'
    } }
}

Describe 'Disable-AgentRecovery' {
    Context 'clears the failure actions and the failure flag, and checks both exit codes' { It 'clears the failure actions and the failure flag, and checks both exit codes' {
        Mock Invoke-ScExe { 0 }
        Disable-AgentRecovery $svcName
        Assert-MockCalled Invoke-ScExe -Times 1 -Exactly -ParameterFilter {
            ($Arguments -join ' ') -eq "failure $svcName reset= 0 actions= $(Get-ScEmptyValue)"
        }
        Assert-MockCalled Invoke-ScExe -Times 1 -Exactly -ParameterFilter { ($Arguments -join ' ') -eq "failureflag $svcName 0" }
    } }

    Context 'never sends a bare "actions=" (sc.exe rejects it with 1639)' { It 'never sends a bare "actions=" (sc.exe rejects it with 1639)' {
        Mock Invoke-ScExe { 0 }
        Disable-AgentRecovery $svcName
        Assert-MockCalled Invoke-ScExe -Times 0 -Exactly -ParameterFilter { $Arguments[0] -eq 'failure' -and $Arguments[-1] -eq 'actions=' }
    } }

    Context 'throws when "sc.exe failure" fails, and does not go on to the flag' { It 'throws when "sc.exe failure" fails, and does not go on to the flag' {
        Mock Invoke-ScExe { 1639 } -ParameterFilter { $Arguments[0] -eq 'failure' }
        Mock Invoke-ScExe { 0 } -ParameterFilter { $Arguments[0] -eq 'failureflag' }
        { Disable-AgentRecovery $svcName } | Should Throw '1639'
        Assert-MockCalled Invoke-ScExe -Times 0 -Exactly -ParameterFilter { $Arguments[0] -eq 'failureflag' }
    } }

    Context 'throws when "sc.exe failureflag" fails' { It 'throws when "sc.exe failureflag" fails' {
        Mock Invoke-ScExe { 0 } -ParameterFilter { $Arguments[0] -eq 'failure' }
        Mock Invoke-ScExe { 5 } -ParameterFilter { $Arguments[0] -eq 'failureflag' }
        { Disable-AgentRecovery $svcName } | Should Throw 'failureflag'
    } }
}

Describe 'Enable-AgentRecovery' {
    Context 'sets restart/5000 and the failure flag' { It 'sets restart/5000 and the failure flag' {
        Mock Invoke-ScExe { 0 }
        Enable-AgentRecovery $svcName
        Assert-MockCalled Invoke-ScExe -Times 1 -Exactly -ParameterFilter { ($Arguments -join ' ') -eq "failure $svcName reset= 86400 actions= restart/5000" }
        Assert-MockCalled Invoke-ScExe -Times 1 -Exactly -ParameterFilter { ($Arguments -join ' ') -eq "failureflag $svcName 1" }
    } }

    Context 'throws on a failed exit code' { It 'throws on a failed exit code' {
        Mock Invoke-ScExe { 5 }
        { Enable-AgentRecovery $svcName } | Should Throw '(5)'
    } }
}

Describe 'Restore-AgentRecovery' {
    Context 'warns instead of throwing when recovery cannot be restored' { It 'warns instead of throwing when recovery cannot be restored' {
        Mock Invoke-ScExe { 5 }
        Mock Write-Warning { }
        Restore-AgentRecovery $svcName | Should Be $false
        Assert-MockCalled Write-Warning -Times 1 -Exactly
    } }
}

Describe 'Stop-AgentAuthorized' {
    Context 'success: recovery off first, markers written, service stopped' { It 'success: recovery off first, markers written, service stopped' {
        Set-LifecycleMocks
        Mock Get-Service { New-FakeService 'Running' }
        Mock Invoke-ScExe { 0 }
        Stop-AgentAuthorized -ServiceName $svcName
        Assert-MockCalled Invoke-ScExe -Times 1 -Exactly -ParameterFilter { ($Arguments -join ' ') -eq "failureflag $svcName 0" }
        Assert-MockCalled Write-AgentMarker -Times 1 -Exactly -ParameterFilter { $path -like '*expected-restart.marker' }
        Assert-MockCalled Write-AgentMarker -Times 1 -Exactly -ParameterFilter { $path -like '*authorized-stop.marker' }
        Assert-MockCalled Stop-Service -Times 1 -Exactly
    } }

    Context 'disable fails: aborts before any marker or stop, restores recovery, reports the disable error' { It 'disable fails: aborts before any marker or stop, restores recovery, reports the disable error' {
        Set-LifecycleMocks
        Mock Get-Service { New-FakeService 'Running' }
        Mock Invoke-ScExe { 0 }
        Mock Invoke-ScExe { 5 } -ParameterFilter { ($Arguments -join ' ') -eq "failureflag $svcName 0" }
        { Stop-AgentAuthorized -ServiceName $svcName } | Should Throw 'Could not turn Service Recovery off'
        Assert-MockCalled Write-AgentMarker -Times 0 -Exactly
        Assert-MockCalled Stop-Service -Times 0 -Exactly
        Assert-MockCalled Invoke-ScExe -Times 1 -Exactly -ParameterFilter { ($Arguments -join ' ') -eq "failure $svcName reset= 86400 actions= restart/5000" }
    } }

    Context 'disable fails and restoring fails too: still reports the disable error, not the restore error' { It 'disable fails and restoring fails too: still reports the disable error, not the restore error' {
        Set-LifecycleMocks
        Mock Get-Service { New-FakeService 'Running' }
        Mock Write-Warning { }
        Mock Invoke-ScExe { 1639 } -ParameterFilter { $Arguments[0] -eq 'failure' -and $Arguments -contains '0' }
        Mock Invoke-ScExe { 1060 } -ParameterFilter { $Arguments -contains 'restart/5000' }
        { Stop-AgentAuthorized -ServiceName $svcName } | Should Throw 'Could not turn Service Recovery off'
        Assert-MockCalled Write-Warning -Times 1 -Exactly
        Assert-MockCalled Stop-Service -Times 0 -Exactly
    } }

    Context 'already stopped and disable fails: no marker is left behind' { It 'already stopped and disable fails: no marker is left behind' {
        Set-LifecycleMocks
        Mock Get-Service { New-FakeService 'Stopped' }
        Mock Invoke-ScExe { 0 }
        Mock Invoke-ScExe { 5 } -ParameterFilter { $Arguments[0] -eq 'failure' -and $Arguments -contains '0' }
        { Stop-AgentAuthorized -ServiceName $svcName } | Should Throw
        Assert-MockCalled Write-AgentMarker -Times 0 -Exactly
    } }

    Context 'stop fails and restoring recovery fails too: reports the stop error, removes both markers' { It 'stop fails and restoring recovery fails too: reports the stop error, removes both markers' {
        Set-LifecycleMocks
        Mock Get-Service { New-FakeService 'Running' }
        Mock Write-Warning { }
        Mock Invoke-ScExe { 0 }
        Mock Invoke-ScExe { 5 } -ParameterFilter { $Arguments -contains 'restart/5000' }
        Mock Stop-Service { throw 'stop refused' }
        { Stop-AgentAuthorized -ServiceName $svcName } | Should Throw 'stop refused'
        Assert-MockCalled Remove-AgentMarker -Times 1 -Exactly -ParameterFilter { $path -like '*authorized-stop.marker' }
        Assert-MockCalled Remove-AgentMarker -Times 1 -Exactly -ParameterFilter { $path -like '*expected-restart.marker' }
        Assert-MockCalled Write-Warning -Times 1 -Exactly
    } }
}

Describe 'Start-AgentAuthorized' {
    Context 'success: recovery on, service started, marker consumed' { It 'success: recovery on, service started, marker consumed' {
        Set-LifecycleMocks
        Mock Invoke-ScExe { 0 }
        Mock Test-Path { $false }
        Start-AgentAuthorized -ServiceName $svcName | Should Be $true
        Assert-MockCalled Start-Service -Times 1 -Exactly
    } }

    Context 'enable fails: does not start, removes the expected-restart marker, rethrows' { It 'enable fails: does not start, removes the expected-restart marker, rethrows' {
        Set-LifecycleMocks
        Mock Invoke-ScExe { 5 }
        { Start-AgentAuthorized -ServiceName $svcName } | Should Throw '(5)'
        Assert-MockCalled Start-Service -Times 0 -Exactly
        Assert-MockCalled Remove-AgentMarker -Times 1 -Exactly -ParameterFilter { $path -like '*expected-restart.marker' }
    } }

    Context 'start fails: removes the expected-restart marker, rethrows' { It 'start fails: removes the expected-restart marker, rethrows' {
        Set-LifecycleMocks
        Mock Invoke-ScExe { 0 }
        Mock Start-Service { throw 'cannot start' }
        { Start-AgentAuthorized -ServiceName $svcName } | Should Throw 'cannot start'
        Assert-MockCalled Remove-AgentMarker -Times 1 -Exactly -ParameterFilter { $path -like '*expected-restart.marker' }
    } }
}

Describe 'Resume-AgentAfterFailedUpgrade' {
    Context 'returns $true when the agent starts again' { It 'returns $true when the agent starts again' {
        Mock Start-AgentAuthorized { $true }
        Resume-AgentAfterFailedUpgrade -ServiceName $svcName | Should Be $true
    } }

    Context 'never throws when the restart fails: warns and returns $false' { It 'never throws when the restart fails: warns and returns $false' {
        Mock Start-AgentAuthorized { throw 'restart failed' }
        Mock Write-Warning { }
        { Resume-AgentAfterFailedUpgrade -ServiceName $svcName } | Should Not Throw
        Resume-AgentAfterFailedUpgrade -ServiceName $svcName | Should Be $false
        Assert-MockCalled Write-Warning -Times 2 -Exactly
    } }
}

Describe 'install.ps1 rollback keeps the original install error' {
    $installPath = Join-Path (Split-Path -Parent $toolsDir) 'install.ps1'
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($installPath, [ref]$null, [ref]$null)
    $catches = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CatchClauseAst] }, $true) |
            Where-Object { $_.Body.Extent.Text -match 'Resume-AgentAfterFailedUpgrade' })

    Context 'has exactly one upgrade rollback catch block' { It 'has exactly one upgrade rollback catch block' {
        $catches.Count | Should Be 1
    } }

    Context 'captures the install error first and rethrows that same error' { It 'captures the install error first and rethrows that same error' {
        $statements = $catches[0].Body.Statements
        $statements[0].Extent.Text | Should Match '^\$installError\s*=\s*\$_$'
        $statements[-1].Extent.Text | Should Match '^throw \$installError$'
    } }

    Context 'no longer calls Start-AgentAuthorized directly in the rollback (it could replace the install error)' { It 'no longer calls Start-AgentAuthorized directly in the rollback (it could replace the install error)' {
        $catches[0].Body.Extent.Text | Should Not Match 'Start-AgentAuthorized'
    } }

    Context 'stops the agent with Stop-AgentAuthorized OUTSIDE the copy try block, so a failed disable aborts before any binary is replaced' { It 'stops the agent with Stop-AgentAuthorized OUTSIDE the copy try block, so a failed disable aborts before any binary is replaced' {
        $tries = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.TryStatementAst] }, $true))
        $copyTry = $tries | Where-Object { $_.Body.Extent.Text -match 'Copy-Item' }
        $copyTry.Body.Extent.Text | Should Not Match 'Stop-AgentAuthorized'
        $stopCall = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Stop-AgentAuthorized' }, $true) | Select-Object -First 1
        $stopCall.Extent.StartOffset | Should BeLessThan $copyTry.Extent.StartOffset
    } }
}

Describe 'uninstall.ps1 turns recovery off with checked exit codes' {
    $uninstallPath = Join-Path (Split-Path -Parent $toolsDir) 'uninstall.ps1'
    $text = Get-Content $uninstallPath -Raw
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($uninstallPath, [ref]$null, [ref]$null)
    $offsetOf = { param($name) ($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq $name }, $true) | Select-Object -First 1).Extent.StartOffset }

    Context 'no unchecked sc.exe failure call' { It 'no unchecked sc.exe failure call' {
        # Command lines only (a comment may mention "sc.exe failure").
        $text | Should Not Match '(?m)^\s*sc\.exe\s+failure'
    } }

    Context 'helpers loaded before the token is spent' { It 'loads AgentServiceLifecycle.ps1 before the single-use token is verified' {
        $dot = $text.IndexOf('tools\AgentServiceLifecycle.ps1')
        $dot | Should BeGreaterThan 0
        # The verify call sits inside generated script text, so find it as text.
        $dot | Should BeLessThan $text.IndexOf('Verifying uninstall token with the manager')
    } }

    Context 'disable before stop' { It 'calls Disable-AgentRecovery before Stop-Service, and exits in its catch block' {
        (& $offsetOf 'Disable-AgentRecovery') | Should BeLessThan (& $offsetOf 'Stop-Service')
        $catch = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CatchClauseAst] }, $true) |
                Where-Object { $_.Body.Extent.Text -match 'Service Recovery could not be turned off' })
        $catch.Count | Should Be 1
        $catch[0].Body.Extent.Text | Should Match 'exit 1'
    } }
}

Describe 'no agent script sends a bare "actions=" to sc.exe' {
    $agentDir = Split-Path -Parent $toolsDir
    $hits = @(Get-ChildItem $agentDir -Recurse -Filter *.ps1 | Where-Object { $_.FullName -notmatch '\\(bin|obj|tests)\\' } |
            Select-String -Pattern 'actions=\s*(\||$)' | ForEach-Object { "$($_.Path):$($_.LineNumber)" })
    Context 'scan' { It 'finds no bare actions= in agent\*.ps1' {
        ($hits -join ', ') | Should BeNullOrEmpty
    } }
}
