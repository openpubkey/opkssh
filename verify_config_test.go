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

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/pktoken/clientinstance"
	"github.com/openpubkey/opkssh/commands"
	"github.com/openpubkey/opkssh/commands/config"
	"github.com/openpubkey/opkssh/policy"
	"github.com/openpubkey/opkssh/policy/files"
	"github.com/openpubkey/opkssh/sshcert"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestExecuteVerify_ServerConfigFailClosed(t *testing.T) {
	t.Parallel()

	// Local OIDC IdP on http://localhost:<port>.
	idpKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pubJWK, err := jwk.PublicKeyOf(idpKey.Public())
	require.NoError(t, err)
	require.NoError(t, pubJWK.Set(jwk.AlgorithmKey, jwa.ES256()))
	require.NoError(t, pubJWK.Set(jwk.KeyIDKey, "verify-cfg-kid"))
	require.NoError(t, pubJWK.Set(jwk.KeyUsageKey, "sig"))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pubJWK))
	jwksJSON, err := json.Marshal(set)
	require.NoError(t, err)

	var issuer string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256"]}`, issuer, issuer+"/jwks")
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksJSON)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	issuer = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)

	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	upkJWK, err := jwk.PublicKeyOf(userKey.Public())
	require.NoError(t, err)
	require.NoError(t, upkJWK.Set(jwk.AlgorithmKey, jwa.ES256()))
	cic, err := clientinstance.NewClaims(upkJWK, map[string]any{})
	require.NoError(t, err)
	cicHash, err := cic.Hash()
	require.NoError(t, err)

	now := time.Now()
	payload, err := json.Marshal(map[string]any{
		"iss":   issuer,
		"aud":   "client-1",
		"sub":   "bob-sub",
		"email": "bob@evil.example",
		"nonce": string(cicHash),
		"iat":   now.Add(-time.Minute).Unix(),
		"exp":   now.Add(time.Hour).Unix(),
	})
	require.NoError(t, err)
	hdr := jws.NewHeaders()
	require.NoError(t, hdr.Set("kid", "verify-cfg-kid"))
	require.NoError(t, hdr.Set("typ", "JWT"))
	idt, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), idpKey, jws.WithProtectedHeaders(hdr)))
	require.NoError(t, err)
	cicTok, err := cic.Sign(userKey, jose.ES256, idt)
	require.NoError(t, err)
	pkt, err := pktoken.New(idt, cicTok)
	require.NoError(t, err)

	cert, err := sshcert.New(pkt, nil, []string{"user"})
	require.NoError(t, err)
	sshSigner, err := ssh.NewSignerFromSigner(userKey)
	require.NoError(t, err)
	mas, err := ssh.NewSignerWithAlgorithms(sshSigner.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoECDSA256})
	require.NoError(t, err)
	sshCert, err := cert.SignCert(mas)
	require.NoError(t, err)
	fields := strings.SplitN(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshCert))), " ", 2)
	keyType, certB64 := fields[0], fields[1]

	pp := &policy.ProviderPolicy{}
	pp.AddRow(policy.ProvidersRow{
		Issuer:           issuer,
		ClientID:         "client-1",
		ExpirationPolicy: "24h",
	})

	allowAll := func(string, *pktoken.PKToken, string, string, string, policy.DenyList, []string) error {
		return nil
	}

	t.Run("MissingConfigAllowsLogin", func(t *testing.T) {
		missingCfg := filepath.Join(t.TempDir(), "does-not-exist.yml")
		v := commands.NewVerifyCmd(allowAll, missingCfg)

		authKey, err := executeVerify(context.Background(), v, pp, config.CacheModeOff, "user", keyType, certB64, nil)
		require.NoError(t, err)
		require.Contains(t, authKey, `cert-authority,principals="user"`)
	})

	t.Run("DanglingSymlinkConfigFailsClosed", func(t *testing.T) {
		dir := t.TempDir()
		linkCfg := filepath.Join(dir, "config.yml")
		if err := os.Symlink(filepath.Join(dir, "missing-target.yml"), linkCfg); err != nil {
			t.Skipf("cannot create symlinks here: %v", err)
		}

		policyCalled := false
		v := commands.NewVerifyCmd(func(string, *pktoken.PKToken, string, string, string, policy.DenyList, []string) error {
			policyCalled = true
			return nil
		}, linkCfg)

		authKey, err := executeVerify(context.Background(), v, pp, config.CacheModeOff, "user", keyType, certB64, nil)
		require.ErrorContains(t, err, "failed to read config file")
		require.Empty(t, authKey)
		require.False(t, policyCalled, "CheckPolicy must not run when server config is a dangling symlink")
	})

	t.Run("MalformedConfigFailsClosed", func(t *testing.T) {
		mockFs := afero.NewMemMapFs()
		badCfg := filepath.Join("/etc/opk", "config.yml")
		require.NoError(t, afero.WriteFile(mockFs, badCfg, []byte("deny_emails: bob@evil.example\n"), 0o640))

		policyCalled := false
		v := commands.NewVerifyCmd(func(string, *pktoken.PKToken, string, string, string, policy.DenyList, []string) error {
			policyCalled = true
			return nil
		}, badCfg)
		v.Fs = mockFs
		v.FilePermChecker = files.PermsChecker{
			Fs: mockFs,
			CmdRunner: func(string, ...string) ([]byte, error) {
				return []byte("root opksshuser"), nil
			},
		}

		authKey, err := executeVerify(context.Background(), v, pp, config.CacheModeOff, "user", keyType, certB64, nil)
		require.ErrorContains(t, err, "failed to parse config file")
		require.Empty(t, authKey)
		require.False(t, policyCalled, "CheckPolicy must not run when server config fails to load")
	})

	if runtime.GOOS != "windows" {
		t.Run("InvalidModeConfigFailsClosed", func(t *testing.T) {
			mockFs := afero.NewMemMapFs()
			badPermCfg := filepath.Join("/etc/opk", "config.yml")
			require.NoError(t, afero.WriteFile(mockFs, badPermCfg, []byte("deny_emails:\n  - bob@evil.example\n"), 0o644))

			policyCalled := false
			v := commands.NewVerifyCmd(func(string, *pktoken.PKToken, string, string, string, policy.DenyList, []string) error {
				policyCalled = true
				return nil
			}, badPermCfg)
			v.Fs = mockFs
			v.FilePermChecker = files.PermsChecker{
				Fs: mockFs,
				CmdRunner: func(string, ...string) ([]byte, error) {
					return []byte("root opksshuser"), nil
				},
			}

			authKey, err := executeVerify(context.Background(), v, pp, config.CacheModeOff, "user", keyType, certB64, nil)
			require.ErrorContains(t, err, "expected one of the following permissions [640], got (644)")
			require.Empty(t, authKey)
			require.False(t, policyCalled, "CheckPolicy must not run when server config fails permission checks")
		})
	}
}
