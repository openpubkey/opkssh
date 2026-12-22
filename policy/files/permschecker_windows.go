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
	"fmt"
	"io/fs"
	"unsafe"

	"github.com/spf13/afero"
	"golang.org/x/sys/windows"
)

// ACE types that share the ACCESS_ALLOWED_ACE layout (header, mask, SID).
const (
	accessAllowedACEType         = 0
	accessDeniedACEType          = 1
	accessAllowedCallbackACEType = 9
	accessDeniedCallbackACEType  = 10
)

// CheckPerm checks that the file at path is owned by requiredOwner and that
// only its owner and administrators can write to it.
//
// A requiredOwner of "root" or "Administrators" accepts Administrators, SYSTEM
// and TrustedInstaller. An empty requiredOwner accepts any owner, and any other
// value is an error. Windows has no permission bits or owning group to compare,
// so requirePerm and requiredGroup are ignored.
func (u *PermsChecker) CheckPerm(path string, requirePerm []fs.FileMode, requiredOwner string, requiredGroup string) error {
	if _, err := u.Fs.Stat(path); err != nil {
		return fmt.Errorf("failed to describe the file at path: %w", err)
	}
	// An in-memory filesystem has no ACLs to read. Compare names, not types, so
	// that a test filesystem that embeds MemMapFs is recognized too.
	if u.Fs.Name() == (&afero.MemMapFs{}).Name() {
		return nil
	}

	if requiredOwner != "" && requiredOwner != "root" && requiredOwner != "Administrators" {
		return fmt.Errorf("unsupported required owner (%s)", requiredOwner)
	}
	sec, err := readWinSecurity(path)
	if err != nil {
		return err
	}
	return checkWinSecurity(sec, requiredOwner != "")
}

// readWinSecurity reads the owner and discretionary ACL of the file or directory at path.
func readWinSecurity(path string) (winSecurity, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return winSecurity{}, fmt.Errorf("failed to read the security descriptor of %s: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return winSecurity{}, fmt.Errorf("failed to read the owner of %s: %v", path, err)
	}
	sec := winSecurity{OwnerSID: owner.String(), AccountName: accountName}

	dacl, _, err := sd.DACL()
	if err != nil {
		return winSecurity{}, fmt.Errorf("failed to read the ACL of %s: %w", path, err)
	}
	if dacl == nil {
		sec.NullDACL = true
		return sec, nil
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return winSecurity{}, fmt.Errorf("failed to read ACL entry %d of %s: %w", i, path, err)
		}
		aceType := ace.Header.AceType
		allow := aceType == accessAllowedACEType || aceType == accessAllowedCallbackACEType
		deny := aceType == accessDeniedACEType || aceType == accessDeniedCallbackACEType
		if !allow && !deny {
			return winSecurity{}, fmt.Errorf("ACL entry %d of %s has an unsupported type (%d)", i, path, aceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		sec.ACEs = append(sec.ACEs, winACE{
			SID:         sid.String(),
			Mask:        uint32(ace.Mask),
			Allow:       allow,
			InheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
		})
	}
	return sec, nil
}

func accountName(sidString string) string {
	sid, err := windows.StringToSid(sidString)
	if err != nil {
		return ""
	}
	account, domain, _, err := sid.LookupAccount("")
	if err != nil {
		return ""
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}

// checkTrustedOwner implements FileSystem.CheckTrustedOwner.
func checkTrustedOwner(path string) error {
	sec, err := readWinSecurity(path)
	if err != nil {
		return err
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("failed to look up the current user: %w", err)
	}
	if !isTrustedOwner(sec.OwnerSID, tokenUser.User.Sid.String()) {
		return fmt.Errorf("%s is owned by (%s), not by an administrator: check its content, then remove it or run: icacls \"%s\" /setowner *%s",
			path, sec.describe(sec.OwnerSID), path, sidAdministrators)
	}
	return nil
}
