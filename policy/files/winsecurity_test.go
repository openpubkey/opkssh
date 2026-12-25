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
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	sidUsers              = "S-1-5-32-545"
	sidAuthenticatedUsers = "S-1-5-11"
	sidEveryone           = "S-1-1-0"
	sidAlice              = "S-1-5-21-1004336348-1177238915-682003330-1001"
	sidBob                = "S-1-5-21-1004336348-1177238915-682003330-1002"
	sidOpksshuser         = "S-1-5-21-1004336348-1177238915-682003330-1003"

	maskFullControl    = 0x1F01FF
	maskModify         = 0x1301BF
	maskReadAndExecute = 0x1200A9
	// maskProgramDataUsers is (WD,AD,WEA,WA), which the stock C:\ProgramData
	// ACL gives BUILTIN\Users on every subdirectory.
	maskProgramDataUsers = 0x000116
)

func allow(sid string, mask uint32) winACE {
	return winACE{SID: sid, Mask: mask, Allow: true}
}

func TestCheckWinSecurity(t *testing.T) {
	adminOnly := []winACE{allow(sidAdministrators, maskFullControl), allow(sidLocalSystem, maskFullControl)}
	withACEs := func(aces ...winACE) []winACE {
		return append(append([]winACE{}, adminOnly...), aces...)
	}

	tests := []struct {
		name              string
		sec               winSecurity
		requireAdminOwner bool
		errContains       string
	}{
		{
			name:              "config directory restricted by the installer",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidOpksshuser, maskReadAndExecute))},
			requireAdminOwner: true,
		},
		{
			name: "policy.d inheriting the stock ProgramData ACL",
			sec: winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(
				winACE{SID: sidCreatorOwner, Mask: maskFullControl, Allow: true, InheritOnly: true},
				allow(sidUsers, maskReadAndExecute),
				allow(sidUsers, maskProgramDataUsers),
				allow(sidOpksshuser, maskReadAndExecute),
			)},
			requireAdminOwner: true,
			errContains:       `write access (0x6) is granted to (BUILTIN\Users S-1-5-32-545)`,
		},
		{
			name:              "plugin config created by a standard user",
			sec:               winSecurity{OwnerSID: sidAlice, ACEs: withACEs(allow(sidAlice, maskFullControl))},
			requireAdminOwner: true,
			errContains:       `expected owner (Administrators, SYSTEM or TrustedInstaller), got (SERVER\alice ` + sidAlice + `)`,
		},
		{
			name:              "plugin command in a new directory under C:\\",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidAuthenticatedUsers, maskModify))},
			requireAdminOwner: true,
			errContains:       "is granted to (" + sidAuthenticatedUsers + ")",
		},
		{
			name: "system binary owned by TrustedInstaller",
			sec: winSecurity{OwnerSID: sidTrustedInstaller, ACEs: []winACE{
				allow(sidTrustedInstaller, maskFullControl),
				allow(sidAdministrators, maskReadAndExecute),
				allow(sidLocalSystem, maskReadAndExecute),
				allow(sidUsers, maskReadAndExecute),
			}},
			requireAdminOwner: true,
		},
		{
			name:              "owned by SYSTEM",
			sec:               winSecurity{OwnerSID: sidLocalSystem, ACEs: adminOnly},
			requireAdminOwner: true,
		},
		{
			name:              "no ACL at all",
			sec:               winSecurity{OwnerSID: sidAdministrators, NullDACL: true},
			requireAdminOwner: true,
			errContains:       "everyone has full access",
		},
		{
			name:              "full control for Everyone",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidEveryone, maskFullControl))},
			requireAdminOwner: true,
			errContains:       "is granted to (" + sidEveryone + ")",
		},
		{
			name:              "generic all for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x10000000))},
			requireAdminOwner: true,
			errContains:       `is granted to (BUILTIN\Users ` + sidUsers + ")",
		},
		{
			name:              "generic write for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x40000000))},
			requireAdminOwner: true,
			errContains:       `is granted to (BUILTIN\Users ` + sidUsers + ")",
		},
		{
			name:              "write data for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x2))},
			requireAdminOwner: true,
			errContains:       "write access (0x2)",
		},
		{
			name:              "append data for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x4))},
			requireAdminOwner: true,
			errContains:       "write access (0x4)",
		},
		{
			name:              "delete child for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x40))},
			requireAdminOwner: true,
			errContains:       "write access (0x40)",
		},
		{
			name:              "delete for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x10000))},
			requireAdminOwner: true,
			errContains:       "write access (0x10000)",
		},
		{
			name:              "change ACL for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x40000))},
			requireAdminOwner: true,
			errContains:       "write access (0x40000)",
		},
		{
			name:              "take ownership for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, 0x80000))},
			requireAdminOwner: true,
			errContains:       "write access (0x80000)",
		},
		{
			name:              "write attributes alone can't change content",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(allow(sidUsers, maskReadAndExecute|0x110))},
			requireAdminOwner: true,
		},
		{
			name:              "deny entry for Users",
			sec:               winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(winACE{SID: sidUsers, Mask: maskModify})},
			requireAdminOwner: true,
		},
		{
			name: "inherit-only write entry does not apply to the directory itself",
			sec: winSecurity{OwnerSID: sidAdministrators, ACEs: withACEs(
				winACE{SID: sidUsers, Mask: maskModify, Allow: true, InheritOnly: true},
			)},
			requireAdminOwner: true,
		},
		{
			name: "home policy file owned and writable by its user",
			sec:  winSecurity{OwnerSID: sidAlice, ACEs: withACEs(allow(sidAlice, maskFullControl))},
		},
		{
			name: "owner rights entry",
			sec:  winSecurity{OwnerSID: sidAlice, ACEs: withACEs(allow(sidOwnerRights, maskFullControl))},
		},
		{
			name:        "home policy file writable by another user",
			sec:         winSecurity{OwnerSID: sidAlice, ACEs: withACEs(allow(sidAlice, maskFullControl), allow(sidBob, maskModify))},
			errContains: "write access (0x10006) is granted to (" + sidBob + ")",
		},
	}
	accountNames := map[string]string{sidUsers: `BUILTIN\Users`, sidAlice: `SERVER\alice`}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.sec.AccountName = func(sid string) string { return accountNames[sid] }
			err := checkWinSecurity(tt.sec, tt.requireAdminOwner)
			if tt.errContains == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.errContains)
			}
		})
	}
}

func TestIsTrustedOwner(t *testing.T) {
	tests := []struct {
		name     string
		ownerSID string
		want     bool
	}{
		{name: "Administrators", ownerSID: sidAdministrators, want: true},
		{name: "SYSTEM", ownerSID: sidLocalSystem, want: true},
		{name: "TrustedInstaller", ownerSID: sidTrustedInstaller, want: true},
		{name: "the user running the command", ownerSID: sidAlice, want: true},
		{name: "another user", ownerSID: sidBob},
		{name: "the Users group", ownerSID: sidUsers},
		{name: "Everyone", ownerSID: sidEveryone},
		{name: "unknown owner", ownerSID: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, isTrustedOwner(tt.ownerSID, sidAlice))
		})
	}
}
