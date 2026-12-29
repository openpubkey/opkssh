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
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/openpubkey/openpubkey/client"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/providers"
	"github.com/openpubkey/opkssh/internal/tokencompression"
	"github.com/stretchr/testify/require"
)

// roundTripJSONArray asserts env JSON parses back to exactly want.
func roundTripJSONArray(t *testing.T, got string, want []string) {
	t.Helper()
	var parsed []string
	require.NoError(t, json.Unmarshal([]byte(got), &parsed))
	require.Equal(t, want, parsed)
}

func CreateMockPKToken(t *testing.T, claims map[string]any) *pktoken.PKToken {
	providerOpts := providers.DefaultMockProviderOpts()
	op, _, idtTemplate, err := providers.NewMockProvider(providerOpts)
	require.NoError(t, err)

	idtTemplate.ExtraClaims = claims

	client, err := client.New(op)
	require.NoError(t, err)

	pkt, err := client.Auth(context.Background())
	require.NoError(t, err)
	return pkt
}

func TestPopulatePluginEnvVarsCompressesOversizedInputs(t *testing.T) {
	const email = "alice@example.com"
	groups := []string{strings.Repeat("development-deployer:", 8000)}
	pkt := CreateMockPKToken(t, map[string]any{"email": email, "groups": groups})
	compact, err := pkt.Compact()
	require.NoError(t, err)
	groupsJSON, err := json.Marshal(groups)
	require.NoError(t, err)
	// This value fits as an argument but exceeds the environment entry limit
	// once the environment variable name and equals sign are included.
	cert := strings.Repeat("a", tokencompression.LinuxExecStringLimit-len("OPKSSH_PLUGIN_K")-1)

	tokens, err := PopulatePluginEnvVars(pkt, "", "alice", cert, "ssh-rsa", nil)
	require.NoError(t, err)
	require.Equal(t, email, tokens["OPKSSH_PLUGIN_EMAIL"])
	for name, original := range map[string]string{
		"OPKSSH_PLUGIN_PKT":     string(compact),
		"OPKSSH_PLUGIN_IDT":     string(pkt.OpToken),
		"OPKSSH_PLUGIN_PAYLOAD": base64.StdEncoding.EncodeToString(pkt.Payload),
		"OPKSSH_PLUGIN_GROUPS":  string(groupsJSON),
		"OPKSSH_PLUGIN_K":       cert,
	} {
		t.Run(name, func(t *testing.T) {
			require.Greater(t, len(name)+len(original)+2, tokencompression.LinuxExecStringLimit)
			value := tokens[name]
			require.LessOrEqual(t, len(name)+len(value)+2, tokencompression.LinuxExecStringLimit)
			encoded, compressed := strings.CutPrefix(value, "gzip-v1:")
			require.True(t, compressed)
			member, err := base64.StdEncoding.DecodeString(encoded)
			require.NoError(t, err)
			reader, err := gzip.NewReader(bytes.NewReader(member))
			require.NoError(t, err)
			defer reader.Close()
			decoded, err := io.ReadAll(reader)
			require.NoError(t, err)
			require.Equal(t, original, string(decoded))
		})
	}
}

func TestNewTokens(t *testing.T) {
	userInfoJson := `{"email":"alice@gmail.com","email_verified":true,"family_name":"Example","given_name":"Alice","name":"Alice Example","picture":"https://example.com/me.jpg","sub":"1234"}`

	tests := []struct {
		name              string
		pkt               *pktoken.PKToken
		userInfoJson      string
		principal         string
		sshCert           string
		keyType           string
		extraArgs         []string
		expectTokens      map[string]string
		expectErrorString string
	}{
		{
			name: "Happy path (all tokens)",
			pkt: CreateMockPKToken(t, map[string]any{
				"email":          "alice@gmail.com",
				"email_verified": true,
				"sub":            "1234",
				"iss":            "https://accounts.example.com",
				"aud":            "test_client_id",
				"exp":            1999999999,
				"nbf":            1234567890,
				"iat":            1999999990,
				"jti":            "abcdefg",
				"groups":         []string{"admin", "user"},
			}),
			userInfoJson: userInfoJson,
			principal:    "root",
			sshCert:      b64("SSH certificate"),
			keyType:      "ssh-rsa",
			extraArgs:    []string{"extraArg1", "extraArg2"},
			expectTokens: map[string]string{
				"OPKSSH_PLUGIN_AUD":            "test_client_id",
				"OPKSSH_PLUGIN_EMAIL":          "alice@gmail.com",
				"OPKSSH_PLUGIN_EMAIL_VERIFIED": "true",
				"OPKSSH_PLUGIN_EXP":            "-",
				"OPKSSH_PLUGIN_EXTRA_ARGS":     `["extraArg1","extraArg2"]`,
				"OPKSSH_PLUGIN_GROUPS":         `["admin","user"]`,
				"OPKSSH_PLUGIN_IAT":            "1999999990",
				"OPKSSH_PLUGIN_IDT":            "-",
				"OPKSSH_PLUGIN_ISS":            "https://accounts.example.com",
				"OPKSSH_PLUGIN_JTI":            "abcdefg",
				"OPKSSH_PLUGIN_K":              b64("SSH certificate"),
				"OPKSSH_PLUGIN_NBF":            "1234567890",
				"OPKSSH_PLUGIN_PAYLOAD":        "-",
				"OPKSSH_PLUGIN_PKT":            "-",
				"OPKSSH_PLUGIN_SUB":            "1234",
				"OPKSSH_PLUGIN_T":              "ssh-rsa",
				"OPKSSH_PLUGIN_U":              "root",
				"OPKSSH_PLUGIN_UPK":            "-",
				"OPKSSH_PLUGIN_USERINFO":       userInfoJson,
			},
		},
		{
			name: "Happy path (minimal tokens)",
			pkt: CreateMockPKToken(t, map[string]any{
				"iat": 1999999990,
			}),
			principal: "root",
			sshCert:   b64("SSH certificate"),
			keyType:   "ssh-rsa",
			expectTokens: map[string]string{
				"OPKSSH_PLUGIN_AUD":            "test_client_id",
				"OPKSSH_PLUGIN_EMAIL":          "",
				"OPKSSH_PLUGIN_EMAIL_VERIFIED": "",
				"OPKSSH_PLUGIN_EXP":            "-",
				"OPKSSH_PLUGIN_EXTRA_ARGS":     "",
				"OPKSSH_PLUGIN_GROUPS":         "",
				"OPKSSH_PLUGIN_IAT":            "1999999990",
				"OPKSSH_PLUGIN_IDT":            "-",
				"OPKSSH_PLUGIN_ISS":            "https://accounts.example.com",
				"OPKSSH_PLUGIN_JTI":            "",
				"OPKSSH_PLUGIN_K":              b64("SSH certificate"),
				"OPKSSH_PLUGIN_NBF":            "",
				"OPKSSH_PLUGIN_PAYLOAD":        "-",
				"OPKSSH_PLUGIN_PKT":            "-",
				"OPKSSH_PLUGIN_SUB":            "me",
				"OPKSSH_PLUGIN_T":              "ssh-rsa",
				"OPKSSH_PLUGIN_U":              "root",
				"OPKSSH_PLUGIN_UPK":            "-",
				"OPKSSH_PLUGIN_USERINFO":       "",
			},
		},
		{
			name: "Happy path (string list audience)",
			pkt: CreateMockPKToken(t, map[string]any{
				"iat": 1999999990,
				"aud": []string{"test_client_id", "other_client_id"},
			}),
			principal: "root",
			sshCert:   b64("SSH certificate"),
			keyType:   "ssh-rsa",
			expectTokens: map[string]string{
				"OPKSSH_PLUGIN_AUD":            `["test_client_id","other_client_id"]`,
				"OPKSSH_PLUGIN_EMAIL":          "",
				"OPKSSH_PLUGIN_EMAIL_VERIFIED": "",
				"OPKSSH_PLUGIN_EXP":            "-",
				"OPKSSH_PLUGIN_EXTRA_ARGS":     "",
				"OPKSSH_PLUGIN_GROUPS":         "",
				"OPKSSH_PLUGIN_IAT":            "1999999990",
				"OPKSSH_PLUGIN_IDT":            "-",
				"OPKSSH_PLUGIN_ISS":            "https://accounts.example.com",
				"OPKSSH_PLUGIN_JTI":            "",
				"OPKSSH_PLUGIN_K":              b64("SSH certificate"),
				"OPKSSH_PLUGIN_NBF":            "",
				"OPKSSH_PLUGIN_PAYLOAD":        "-",
				"OPKSSH_PLUGIN_PKT":            "-",
				"OPKSSH_PLUGIN_SUB":            "me",
				"OPKSSH_PLUGIN_T":              "ssh-rsa",
				"OPKSSH_PLUGIN_U":              "root",
				"OPKSSH_PLUGIN_UPK":            "-",
				"OPKSSH_PLUGIN_USERINFO":       "",
			},
		},
		{
			// Some OPs send email_verified as a string rather than a bool.
			// See https://github.com/oauth2-proxy/oauth2-proxy/issues/629.
			name: "Email verified sent as a string",
			pkt: CreateMockPKToken(t, map[string]any{
				"email":          "alice@gmail.com",
				"email_verified": "true",
				"iat":            1999999990,
			}),
			userInfoJson: `{"email":"alice@gmail.com","email_verified":"true","sub":"me"}`,
			principal:    "root",
			sshCert:      b64("SSH certificate"),
			keyType:      "ssh-rsa",
			expectTokens: map[string]string{
				"OPKSSH_PLUGIN_AUD":            "test_client_id",
				"OPKSSH_PLUGIN_EMAIL":          "alice@gmail.com",
				"OPKSSH_PLUGIN_EMAIL_VERIFIED": "true",
				"OPKSSH_PLUGIN_EXP":            "-",
				"OPKSSH_PLUGIN_EXTRA_ARGS":     "",
				"OPKSSH_PLUGIN_GROUPS":         "",
				"OPKSSH_PLUGIN_IAT":            "1999999990",
				"OPKSSH_PLUGIN_IDT":            "-",
				"OPKSSH_PLUGIN_ISS":            "https://accounts.example.com",
				"OPKSSH_PLUGIN_JTI":            "",
				"OPKSSH_PLUGIN_K":              b64("SSH certificate"),
				"OPKSSH_PLUGIN_NBF":            "",
				"OPKSSH_PLUGIN_PAYLOAD":        "-",
				"OPKSSH_PLUGIN_PKT":            "-",
				"OPKSSH_PLUGIN_SUB":            "me",
				"OPKSSH_PLUGIN_T":              "ssh-rsa",
				"OPKSSH_PLUGIN_U":              "root",
				"OPKSSH_PLUGIN_UPK":            "-",
				"OPKSSH_PLUGIN_USERINFO":       `{"email":"alice@gmail.com","email_verified":"true","sub":"me"}`,
			},
		},
		{
			name: "Email verified sent as the string false",
			pkt: CreateMockPKToken(t, map[string]any{
				"email":          "alice@gmail.com",
				"email_verified": "false",
				"iat":            1999999990,
			}),
			principal: "root",
			sshCert:   b64("SSH certificate"),
			keyType:   "ssh-rsa",
			expectTokens: map[string]string{
				"OPKSSH_PLUGIN_AUD":            "test_client_id",
				"OPKSSH_PLUGIN_EMAIL":          "alice@gmail.com",
				"OPKSSH_PLUGIN_EMAIL_VERIFIED": "false",
				"OPKSSH_PLUGIN_EXP":            "-",
				"OPKSSH_PLUGIN_EXTRA_ARGS":     "",
				"OPKSSH_PLUGIN_GROUPS":         "",
				"OPKSSH_PLUGIN_IAT":            "1999999990",
				"OPKSSH_PLUGIN_IDT":            "-",
				"OPKSSH_PLUGIN_ISS":            "https://accounts.example.com",
				"OPKSSH_PLUGIN_JTI":            "",
				"OPKSSH_PLUGIN_K":              b64("SSH certificate"),
				"OPKSSH_PLUGIN_NBF":            "",
				"OPKSSH_PLUGIN_PAYLOAD":        "-",
				"OPKSSH_PLUGIN_PKT":            "-",
				"OPKSSH_PLUGIN_SUB":            "me",
				"OPKSSH_PLUGIN_T":              "ssh-rsa",
				"OPKSSH_PLUGIN_U":              "root",
				"OPKSSH_PLUGIN_UPK":            "-",
				"OPKSSH_PLUGIN_USERINFO":       "",
			},
		},
		{
			name: "Wrong type for email_verified claim in ID token",
			pkt: CreateMockPKToken(t, map[string]any{
				"email_verified": 1234,
			}),
			principal:         "root",
			sshCert:           b64("SSH certificate"),
			keyType:           "ssh-rsa",
			expectErrorString: "error unmarshalling pk token payload",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tokens, err := PopulatePluginEnvVars(tt.pkt, tt.userInfoJson, tt.principal, tt.sshCert, tt.keyType, tt.extraArgs)
			if tt.expectErrorString != "" {
				require.Error(t, err)
				require.ErrorContains(t, err, tt.expectErrorString)
			} else {
				require.NoError(t, err)
				require.NotNil(t, tokens)

				// Simple smoke test that these values where set. They are random so we check equality.
				require.Equal(t, len(strings.Split(tokens["OPKSSH_PLUGIN_PKT"], ":")), 5)
				tokens["OPKSSH_PLUGIN_PKT"] = "-"

				require.Equal(t, len(strings.Split(tokens["OPKSSH_PLUGIN_IDT"], ".")), 3)
				tokens["OPKSSH_PLUGIN_IDT"] = "-"

				require.Greater(t, len(tokens["OPKSSH_PLUGIN_UPK"]), 10)
				tokens["OPKSSH_PLUGIN_UPK"] = "-"

				require.Greater(t, len(tokens["OPKSSH_PLUGIN_PAYLOAD"]), 10)
				tokens["OPKSSH_PLUGIN_PAYLOAD"] = "-"

				require.Greater(t, len(tokens["OPKSSH_PLUGIN_EXP"]), 8)
				tokens["OPKSSH_PLUGIN_EXP"] = "-"

				require.Equal(t, tt.expectTokens, tokens)
			}
		})
	}
}

func TestPluginEnvJSONEscapesSpecialChars(t *testing.T) {
	groups := []string{`x","ssh-admins`, `a\b`}
	pkt := CreateMockPKToken(t, map[string]any{
		"groups": groups,
		"iat":    1999999990,
	})
	tokens, err := PopulatePluginEnvVars(pkt, "", "root", b64("SSH certificate"), "ssh-rsa", nil)
	require.NoError(t, err)
	roundTripJSONArray(t, tokens["OPKSSH_PLUGIN_GROUPS"], groups)
}

func TestAudienceUnmarshalJSONEscapesSpecialChars(t *testing.T) {
	raw := []byte(`["client\",\"injected","other"]`)
	// Simulate IdP multi-aud claim values that contain quote/backslash metacharacters.
	input, err := json.Marshal([]string{`client","injected`, `a\b`, "other"})
	require.NoError(t, err)

	var aud Audience
	require.NoError(t, aud.UnmarshalJSON(input))
	roundTripJSONArray(t, string(aud), []string{`client","injected`, `a\b`, "other"})

	// Control: already-escaped JSON array still unmarshals cleanly.
	var aud2 Audience
	require.NoError(t, aud2.UnmarshalJSON(raw))
	roundTripJSONArray(t, string(aud2), []string{`client","injected`, "other"})
}
