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
	"fmt"
	"slices"
)

const (
	sidAdministrators   = "S-1-5-32-544"
	sidLocalSystem      = "S-1-5-18"
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
	sidCreatorOwner     = "S-1-3-0"
	sidOwnerRights      = "S-1-3-4"
)

// adminOwnerSIDs are the owners accepted where a Unix system would require root.
var adminOwnerSIDs = []string{sidAdministrators, sidLocalSystem, sidTrustedInstaller}

// winWriteMask is every access right that lets its holder change a file's
// content, replace it, or rewrite its ACL or owner. On a directory the same
// bits mean adding files, adding subdirectories and deleting children.
const winWriteMask = 0x00000002 | // FILE_WRITE_DATA / FILE_ADD_FILE
	0x00000004 | // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
	0x00000040 | // FILE_DELETE_CHILD
	0x00010000 | // DELETE
	0x00040000 | // WRITE_DAC
	0x00080000 | // WRITE_OWNER
	0x40000000 | // GENERIC_WRITE
	0x10000000 // GENERIC_ALL

// winACE is one entry of a Windows discretionary ACL.
type winACE struct {
	SID         string
	Mask        uint32
	Allow       bool
	InheritOnly bool
}

// winSecurity is the owner and discretionary ACL of a Windows file or directory.
type winSecurity struct {
	OwnerSID string
	// NullDACL is true when the object has no DACL, which grants everyone full access.
	NullDACL bool
	ACEs     []winACE
	// AccountName returns the account name of a SID for error messages, or
	// "" if it has none. It may be nil.
	AccountName func(sid string) string
}

// checkWinSecurity returns an error unless only the owner and administrators
// can write to the object and, if requireAdminOwner is set, the owner is an
// administrator too.
func checkWinSecurity(sec winSecurity, requireAdminOwner bool) error {
	if requireAdminOwner && !slices.Contains(adminOwnerSIDs, sec.OwnerSID) {
		return fmt.Errorf("expected owner (Administrators, SYSTEM or TrustedInstaller), got (%s)", sec.describe(sec.OwnerSID))
	}
	if sec.NullDACL {
		return fmt.Errorf("the file has no ACL, so everyone has full access")
	}
	trustedWriters := append([]string{sec.OwnerSID, sidCreatorOwner, sidOwnerRights}, adminOwnerSIDs...)
	for _, ace := range sec.ACEs {
		if !ace.Allow || ace.InheritOnly || ace.Mask&winWriteMask == 0 {
			continue
		}
		if !slices.Contains(trustedWriters, ace.SID) {
			return fmt.Errorf("write access (0x%x) is granted to (%s)", ace.Mask&winWriteMask, sec.describe(ace.SID))
		}
	}
	return nil
}

func (sec winSecurity) describe(sid string) string {
	if sec.AccountName != nil {
		if name := sec.AccountName(sid); name != "" {
			return name + " " + sid
		}
	}
	return sid
}

// isTrustedOwner reports whether a file owned by ownerSID was created by an
// administrator account or by currentUserSID, the user running this process.
func isTrustedOwner(ownerSID string, currentUserSID string) bool {
	return ownerSID == currentUserSID || slices.Contains(adminOwnerSIDs, ownerSID)
}
