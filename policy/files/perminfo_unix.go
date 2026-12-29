//go:build !windows
// +build !windows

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

// RequiredPerms defines the expected permissions for each opkssh resource type
// on Unix/Linux systems.
var RequiredPerms = struct {
	// SystemPolicy is the system-wide policy file
	// (e.g. /etc/opk/auth_id).
	SystemPolicy PermInfo
	// HomePolicy is the per-user policy file
	// (e.g. ~/.opk/auth_id).
	HomePolicy PermInfo
	// Providers is the provider configuration file
	// (e.g. /etc/opk/providers).
	Providers PermInfo
	// Config is the server configuration file
	// (e.g. /etc/opk/config.yml).
	Config PermInfo
	// PluginsDir is the directory containing policy plugin definitions
	// (e.g. /etc/opk/policy.d).
	// As this is read by "opkssh verify" running as user "opksshuser"
	// the group needs to be "opksshuser". Empty "Group" defaults to "root"
	PluginsDir PermInfo
	// PluginFile is an individual plugin YAML file inside the plugins
	// directory.
	// As this is read by "opkssh verify" running as user "opksshuser"
	// the group needs to be "opksshuser". Empty "Group" defaults to "root"
	PluginFile PermInfo
}{
	SystemPolicy: PermInfo{
		Mode:      ModeSystemPerms, // 0o640
		Owner:     "root",
		Group:     "opksshuser",
		MustExist: true,
	},
	HomePolicy: PermInfo{
		Mode:      ModeHomePerms, // 0o600
		Owner:     "",            // owner is the user themselves
		Group:     "",
		MustExist: false,
	},
	Providers: PermInfo{
		Mode:      ModeSystemPerms, // 0o640
		Owner:     "root",
		Group:     "opksshuser",
		MustExist: false,
	},
	Config: PermInfo{
		Mode:  ModeSystemPerms, // 0o640
		Owner: "root",
		// The group is opksshuser or the primary group of the account
		// configured as AuthorizedKeysCommandUser, so it cannot be a fixed
		// value here. opkssh verify enforces it at runtime (see
		// commands.defaultConfigGroups).
		Group:     "",
		MustExist: false,
	},
	PluginsDir: PermInfo{
		Mode:      0o750,
		Owner:     "root",
		Group:     "opksshuser",
		MustExist: false,
	},
	PluginFile: PermInfo{
		Mode:      ModeSystemPerms, // 0o640
		Owner:     "root",
		Group:     "opksshuser",
		MustExist: false,
	},
}

// SystemFileOwner is the owner opkssh verify requires of the system policy
// and providers files. It is empty, meaning any owner, because /etc/opk can
// only be written by root.
const SystemFileOwner = ""
