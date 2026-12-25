// Copyright 2025 OpenPubkey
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

package plugins

import (
	"fmt"

	"github.com/kballard/go-shellquote"
	"gopkg.in/yaml.v3"
)

// PluginConfig represents the structure of a policy command configuration.
type PluginConfig struct {
	Name    string `yaml:"name"`
	Command string `yaml:"command"`
}

// commandLine splits the configured command into the program and its arguments.
func (c PluginConfig) commandLine() ([]string, error) {
	command, err := shellquote.Split(c.Command)
	if err != nil {
		return nil, err
	}
	if len(command) == 0 {
		return nil, fmt.Errorf("policy plugin config has no command")
	}
	return command, nil
}

// CommandPath returns the program that the policy plugin config in
// configYAML runs, without its arguments.
func CommandPath(configYAML []byte) (string, error) {
	var config PluginConfig
	if err := yaml.Unmarshal(configYAML, &config); err != nil {
		return "", err
	}
	command, err := config.commandLine()
	if err != nil {
		return "", err
	}
	return command[0], nil
}
