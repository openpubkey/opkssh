//go:build windows
// +build windows

// Copyright 2026 OpenPubkey
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

package files

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

const (
	usersGroup          = "*S-1-5-32-545"
	administratorsGroup = "*" + sidAdministrators
	maskUsersAddFiles   = 0x116 // (WD,AD,WEA,WA), as C:\ProgramData grants BUILTIN\Users
)

func icacls(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("icacls", args...).CombinedOutput()
	require.NoError(t, err, "icacls %v: %s", args, out)
}

// restrict applies the ACL the installer gives the config directory: nothing
// inherited and full control for Administrators and SYSTEM only. The owner
// keeps control through the OWNER RIGHTS entry, so the test can still clean up.
func restrict(t *testing.T, path string) string {
	t.Helper()
	inherit := ""
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		inherit = "(OI)(CI)"
	}
	icacls(t, path, "/inheritance:r", "/grant:r",
		administratorsGroup+":"+inherit+"F", "*"+sidLocalSystem+":"+inherit+"F", "*"+sidOwnerRights+":"+inherit+"F")
	return path
}

func newFileIn(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "plugin.yml")
	require.NoError(t, os.WriteFile(path, []byte("name: x\n"), 0o600))
	return path
}

// TestCheckPermOnNTFS checks real NTFS ACLs, set with icacls, through the
// CheckPerm that opkssh verify calls.
func TestCheckPermOnNTFS(t *testing.T) {
	checker := NewPermsChecker(afero.NewOsFs())

	tests := []struct {
		name        string
		setup       func(t *testing.T, programData string) string
		errContains string
	}{
		{
			name: "policy.d inherits write access for Users through the config directory",
			setup: func(t *testing.T, programData string) string {
				icacls(t, programData, "/grant", usersGroup+":(CI)(WD,AD,WEA,WA)")
				policyDir := filepath.Join(programData, "opk", "policy.d")
				require.NoError(t, os.MkdirAll(policyDir, 0o750))
				return policyDir
			},
			errContains: "is granted to",
		},
		{
			name: "restricting the config directory repairs the policy.d inside it",
			setup: func(t *testing.T, programData string) string {
				icacls(t, programData, "/grant", usersGroup+":(CI)(WD,AD,WEA,WA)")
				policyDir := filepath.Join(programData, "opk", "policy.d")
				require.NoError(t, os.MkdirAll(policyDir, 0o750))
				restrict(t, filepath.Join(programData, "opk"))
				return policyDir
			},
		},
		{
			name: "plugin file that Users may write",
			setup: func(t *testing.T, programData string) string {
				path := restrict(t, newFileIn(t, programData))
				icacls(t, path, "/grant", usersGroup+":(W)")
				return path
			},
			errContains: "S-1-5-32-545",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := checker.CheckPerm(tt.setup(t, t.TempDir()), nil, "", "")
			if tt.errContains == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.errContains)
			}
		})
	}
}

// TestReadWinSecurity checks that the owner and each ACL entry that icacls set
// on a real directory are read back. Windows may list other entries as well.
func TestReadWinSecurity(t *testing.T) {
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	dir := restrict(t, t.TempDir())
	icacls(t, dir, "/grant", usersGroup+":(CI)(WD,AD,WEA,WA)")
	icacls(t, dir, "/grant", "*S-1-1-0:(OI)(CI)(IO)(M)")
	// Last, because it also stops this process changing the ACL again.
	icacls(t, dir, "/deny", "*S-1-5-11:(WDAC)")

	sec, err := readWinSecurity(dir)
	require.NoError(t, err)

	// An elevated process creates files owned by Administrators or by its user.
	require.Contains(t, []string{tokenUser.User.Sid.String(), sidAdministrators}, sec.OwnerSID)
	require.False(t, sec.NullDACL)
	entries := map[string]winACE{}
	for _, ace := range sec.ACEs {
		entries[ace.SID] = ace
	}
	for _, fullControl := range []string{sidAdministrators, sidLocalSystem, sidOwnerRights} {
		require.Equal(t, winACE{SID: fullControl, Mask: 0x1F01FF, Allow: true}, entries[fullControl], "all entries: %+v", sec.ACEs)
	}
	users := entries["S-1-5-32-545"]
	require.True(t, users.Allow)
	require.False(t, users.InheritOnly)
	require.Equal(t, uint32(maskUsersAddFiles), users.Mask&maskUsersAddFiles)
	require.Zero(t, users.Mask&0x40000, "Users were not given the right to change the ACL")

	denied, ok := entries["S-1-5-11"]
	require.True(t, ok, "the deny entry was not read")
	require.False(t, denied.Allow)
	require.Equal(t, uint32(0x40000), denied.Mask&0x40000)

	inheritOnly := entries["S-1-1-0"]
	require.True(t, inheritOnly.Allow)
	require.True(t, inheritOnly.InheritOnly)
}
