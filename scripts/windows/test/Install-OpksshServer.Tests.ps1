# Requires -Version 5.1

BeforeAll {
    $scriptPath = Join-Path $PSScriptRoot "..\Install-OpksshServer.ps1"

    # Use AST parsing to extract only the functions we need for testing
    # without executing the script (which has #Requires -RunAsAdministrator)
    $scriptContent = Get-Content -Path $scriptPath -Raw

    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($scriptContent, [ref]$tokens, [ref]$errors)

    $functionsToLoad = @('Set-SshdConfiguration', 'Write-Log', 'Get-OpksshVerifyRejection', 'Assert-OpksshDirectoryTrusted', 'New-OpksshConfiguration', 'Test-OpksshVersion')
    foreach ($funcName in $functionsToLoad) {
        $funcAst = $ast.Find(
            {
                param($node)
                $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq $funcName
            }.GetNewClosure(),
            $true
        )

        if (-not $funcAst) {
            throw "Could not find function '$funcName' in $scriptPath."
        }

        . ([scriptblock]::Create($funcAst.Extent.Text))
    }
}

Describe "Set-SshdConfiguration" {
    # Tests that Set-SshdConfiguration correctly detects, preserves, and
    # updates AuthorizedKeysCommand/AuthorizedKeysCommandUser in sshd_config.
    It "returns true when sshd_config already matches desired configuration" {
        $tempPath = Join-Path $env:TEMP "sshd_config.test.$([guid]::NewGuid().ToString())"
        $binaryPath = "C:\Program Files\opkssh\opkssh.exe"
        $authUser = "opksshuser"
        $quotedBinary = "`"$binaryPath`""

        @(
            "# Comment",
            "AuthorizedKeysCommand $quotedBinary verify %u %k %t",
            "AuthorizedKeysCommandUser $authUser"
        ) | Set-Content -Path $tempPath -Force

        $result = Set-SshdConfiguration -BinaryPath $binaryPath -AuthCmdUser $authUser -SshdConfigPath $tempPath
        $result | Should -BeTrue

        $final = Get-Content -Path $tempPath -Raw
        $final | Should -Match $([regex]::Escape("AuthorizedKeysCommand $quotedBinary verify %u %k %t"))
        $final | Should -Match $([regex]::Escape("AuthorizedKeysCommandUser $authUser"))
    }

    It "returns false when a different AuthorizedKeysCommand is present and overwrite is not set" {
        $tempPath = Join-Path $env:TEMP "sshd_config.test.$([guid]::NewGuid().ToString())"
        @(
            'AuthorizedKeysCommand "C:\Other\opkssh.exe" verify %u %k %t',
            'AuthorizedKeysCommandUser otheruser'
        ) | Set-Content -Path $tempPath -Force

        $result = Set-SshdConfiguration -BinaryPath "C:\Program Files\opkssh\opkssh.exe" -AuthCmdUser "opksshuser" -SshdConfigPath $tempPath
        $result | Should -BeFalse
    }

    It "overwrites existing configuration when -OverwriteConfig is set" {
        $tempPath = Join-Path $env:TEMP "sshd_config.test.$([guid]::NewGuid().ToString())"
        @(
            'AuthorizedKeysCommand "C:\Other\opkssh.exe" verify %u %k %t',
            'AuthorizedKeysCommandUser otheruser'
        ) | Set-Content -Path $tempPath -Force

        $binaryPath = "C:\Program Files\opkssh\opkssh.exe"
        $authUser = "opksshuser"
        $quotedBinary = "`"$binaryPath`""

        $result = Set-SshdConfiguration -BinaryPath $binaryPath -AuthCmdUser $authUser -OverwriteConfig $true -SshdConfigPath $tempPath
        $result | Should -BeTrue

        $final = Get-Content -Path $tempPath -Raw
        $final | Should -Match $([regex]::Escape("AuthorizedKeysCommand $quotedBinary verify %u %k %t"))
        $final | Should -Match $([regex]::Escape("AuthorizedKeysCommandUser $authUser"))
    }
}

BeforeDiscovery {
    $currentUser = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    $notElevated = -not $currentUser.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

Describe "New-OpksshConfiguration" -Skip:$notElevated {
    # New-OpksshConfiguration makes Administrators the owner of the config
    # directory, which only an elevated session can do, so these tests are
    # skipped elsewhere. They set and read real NTFS ACLs. C:\ProgramData gives BUILTIN\Users the right to
    # create files in every subdirectory; New-ProgramDataLikeDirectory
    # reproduces that on a test directory.

    BeforeAll {
        $script:AdministratorsSid = 'S-1-5-32-544'
        $script:UsersSid = 'S-1-5-32-545'
        $script:CurrentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

        function New-ProgramDataLikeDirectory {
            $path = Join-Path $TestDrive ([Guid]::NewGuid().ToString())
            New-Item -ItemType Directory -Path $path | Out-Null
            & icacls.exe $path '/grant' "*${script:UsersSid}:(CI)(WD,AD,WEA,WA)" '/Q' | Out-Null
            return $path
        }

        function Get-NonAdminWriter {
            param([string]$Path)
            $writeRights = [System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
            (Get-Acl -LiteralPath $Path).GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) |
                Where-Object {
                    $_.AccessControlType -eq 'Allow' -and
                    ($_.FileSystemRights -band $writeRights) -and
                    $_.IdentityReference.Value -notin @($script:AdministratorsSid, 'S-1-5-18')
                } |
                ForEach-Object { $_.IdentityReference.Value } |
                Sort-Object -Unique
        }

        function Get-OwnerSid {
            param([string]$Path)
            (Get-Acl -LiteralPath $Path).GetOwner([System.Security.Principal.SecurityIdentifier]).Value
        }
    }

    It "creates a config directory that only administrators can write to" {
        $config = Join-Path (New-ProgramDataLikeDirectory) "opk"

        New-OpksshConfiguration -ConfigPath $config -AuthCmdUser $env:USERNAME

        $adminOnly = @($config, (Join-Path $config "policy.d"), (Join-Path $config "auth_id"),
                       (Join-Path $config "providers"), (Join-Path $config "config.yml"))
        foreach ($path in $adminOnly) {
            Get-NonAdminWriter $path | Should -BeNullOrEmpty -Because "$path must not be writable by other accounts"
        }
        Get-OwnerSid $config | Should -Be $script:AdministratorsSid
        Get-OwnerSid (Join-Path $config "policy.d") | Should -Be $script:AdministratorsSid
        Get-NonAdminWriter (Join-Path $config "logs") | Should -Be $script:CurrentUserSid
    }

    It "restricts a config directory left open by an earlier install" {
        $config = Join-Path (New-ProgramDataLikeDirectory) "opk"
        New-Item -ItemType Directory -Path (Join-Path $config "policy.d") | Out-Null
        Get-NonAdminWriter (Join-Path $config "policy.d") | Should -Contain $script:UsersSid

        New-OpksshConfiguration -ConfigPath $config -AuthCmdUser $env:USERNAME

        Get-NonAdminWriter $config | Should -BeNullOrEmpty
        Get-NonAdminWriter (Join-Path $config "policy.d") | Should -BeNullOrEmpty
    }

    It "refuses a config directory that someone else owns and changes nothing" {
        $config = Join-Path (New-ProgramDataLikeDirectory) "opk"
        New-Item -ItemType Directory -Path $config | Out-Null
        & icacls.exe $config '/setowner' "*${script:UsersSid}" '/Q' | Out-Null

        { New-OpksshConfiguration -ConfigPath $config -AuthCmdUser $env:USERNAME } |
            Should -Throw -ExpectedMessage "*not by Administrators*"

        Get-OwnerSid $config | Should -Be $script:UsersSid
        Get-ChildItem -LiteralPath $config -Force | Should -BeNullOrEmpty
    }
}

Describe "Assert-OpksshDirectoryTrusted" {
    It "accepts a directory that does not exist" {
        { Assert-OpksshDirectoryTrusted -Path (Join-Path $TestDrive "missing") } | Should -Not -Throw
    }

    It "fails when it cannot look a directory up" {
        { Assert-OpksshDirectoryTrusted -Path "nosuchdrive:\opk" } | Should -Throw
    }
}

Describe "Test-OpksshVersion" {
    It "refuses versions without the permissions report that the installer needs" {
        { Test-OpksshVersion -Version "v0.18.0" } | Should -Throw -ExpectedMessage "*v0.19.0*"
        Test-OpksshVersion -Version "v0.19.0" | Should -BeTrue
    }
}

Describe "New-OpksshConfiguration with a junction" {
    # Any user can create a junction, so these tests need no elevation.

    It "refuses a config directory that is a junction and leaves its target alone" {
        $target = Join-Path $TestDrive ([Guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path $target | Out-Null
        $config = "$target-link"
        New-Item -ItemType Junction -Path $config -Target $target | Out-Null

        { New-OpksshConfiguration -ConfigPath $config -AuthCmdUser "opksshuser" } |
            Should -Throw -ExpectedMessage "*is a link to another directory*"

        Get-ChildItem -LiteralPath $target -Force | Should -BeNullOrEmpty
    }

    It "refuses a config directory that is a junction to a missing directory" {
        $target = Join-Path $TestDrive ([Guid]::NewGuid().ToString())
        New-Item -ItemType Directory -Path $target | Out-Null
        $config = "$target-link"
        New-Item -ItemType Junction -Path $config -Target $target | Out-Null
        Remove-Item -LiteralPath $target

        { New-OpksshConfiguration -ConfigPath $config -AuthCmdUser "opksshuser" } |
            Should -Throw -ExpectedMessage "*is a link to another directory*"

        Test-Path -LiteralPath $target | Should -BeFalse
    }
}

Describe "Get-OpksshVerifyRejection" {
    # A stand-in for opkssh.exe that prints a prepared "permissions check
    # --json" report, so these tests need neither a build nor elevation.

    BeforeAll {
        function New-FakeOpkssh {
            param([string]$Report)
            $dir = Join-Path $TestDrive ([Guid]::NewGuid().ToString())
            New-Item -ItemType Directory -Path $dir | Out-Null
            Set-Content -Path (Join-Path $dir "report.json") -Value $Report
            $binary = Join-Path $dir "opkssh.cmd"
            Set-Content -Path $binary -Value '@type "%~dp0report.json"'
            return $binary
        }
    }

    It "returns the path and reason of each file verify would refuse" {
        $binary = New-FakeOpkssh -Report @'
{"ok": false, "problems": ["x"], "files": [
  {"path": "C:\\ProgramData\\opk\\auth_id", "exists": true, "perms_error": "write access (0x6) is granted to (BUILTIN\\Users S-1-5-32-545)"},
  {"path": "C:\\ProgramData\\opk\\providers", "exists": true, "acl_problems": ["something verify does not check"]},
  {"path": "C:\\ProgramData\\opk\\policy.d", "exists": true, "perms_error": "expected owner (Administrators, SYSTEM or TrustedInstaller), got (HOST\\alice S-1-5-21-1-2-3-1001)"}
]}
'@

        $rejected = @(Get-OpksshVerifyRejection -BinaryPath $binary)

        $rejected | Should -Be @(
            'C:\ProgramData\opk\auth_id: write access (0x6) is granted to (BUILTIN\Users S-1-5-32-545)',
            'C:\ProgramData\opk\policy.d: expected owner (Administrators, SYSTEM or TrustedInstaller), got (HOST\alice S-1-5-21-1-2-3-1001)'
        )
    }

    It "returns nothing when verify would accept every file" {
        $binary = New-FakeOpkssh -Report '{"ok": true, "problems": [], "files": [{"path": "C:\\ProgramData\\opk\\auth_id", "exists": true}]}'

        @(Get-OpksshVerifyRejection -BinaryPath $binary).Count | Should -Be 0
    }

    It "fails when the binary does not return a report" {
        $binary = New-FakeOpkssh -Report '{"error": "unknown command"}'

        { Get-OpksshVerifyRejection -BinaryPath $binary } | Should -Throw -ExpectedMessage "*before v0.19.0*"
    }
}
