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

package commands

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/openpubkey/openpubkey/discover"
	"github.com/openpubkey/openpubkey/jose"
	"github.com/openpubkey/openpubkey/pktoken"
	"github.com/openpubkey/openpubkey/pktoken/clientinstance"
	"github.com/openpubkey/openpubkey/providers"
	"github.com/openpubkey/openpubkey/verifier"
	"github.com/openpubkey/opkssh/policy"
	"github.com/openpubkey/opkssh/policy/plugins"
	"github.com/openpubkey/opkssh/sshcert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type refreshedTestPolicyLoader struct {
	p *policy.Policy
}

func (l refreshedTestPolicyLoader) Load() (*policy.Policy, policy.Source, error) {
	return l.p, policy.FileSource("/etc/opk/auth_id"), nil
}

type refreshedTestIdP struct {
	srv      *httptest.Server
	key      *ecdsa.PrivateKey
	jwksJSON []byte
}

func newRefreshedTestIdP(t *testing.T) *refreshedTestIdP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pubJWK, err := jwk.PublicKeyOf(key.Public())
	require.NoError(t, err)
	require.NoError(t, pubJWK.Set(jwk.AlgorithmKey, jwa.ES256()))
	require.NoError(t, pubJWK.Set(jwk.KeyIDKey, "test-kid-1"))
	require.NoError(t, pubJWK.Set(jwk.KeyUsageKey, "sig"))
	set := jwk.NewSet()
	require.NoError(t, set.AddKey(pubJWK))
	jwksJSON, err := json.Marshal(set)
	require.NoError(t, err)

	idp := &refreshedTestIdP{key: key, jwksJSON: jwksJSON}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		base := idp.srv.URL
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"jwks_uri":%q,"authorization_endpoint":%q,`+
			`"token_endpoint":%q,"userinfo_endpoint":%q,`+
			`"subject_types_supported":["public"],`+
			`"id_token_signing_alg_values_supported":["ES256"]}`,
			base, base+"/jwks", base+"/auth", base+"/token", base+"/userinfo")
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(idp.jwksJSON)
	})
	idp.srv = httptest.NewServer(mux)
	t.Cleanup(idp.srv.Close)
	return idp
}

func (i *refreshedTestIdP) signIDToken(t *testing.T, claims map[string]any) []byte {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	hdr := jws.NewHeaders()
	require.NoError(t, hdr.Set("kid", "test-kid-1"))
	require.NoError(t, hdr.Set("typ", "JWT"))
	tok, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), i.key, jws.WithProtectedHeaders(hdr)))
	require.NoError(t, err)
	return tok
}

func (i *refreshedTestIdP) mintPKToken(t *testing.T, extraClaims map[string]any) (*pktoken.PKToken, *ecdsa.PrivateKey) {
	t.Helper()
	userKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	upkJWK, err := jwk.PublicKeyOf(userKey.Public())
	require.NoError(t, err)
	require.NoError(t, upkJWK.Set(jwk.AlgorithmKey, jwa.ES256()))

	cic, err := clientinstance.NewClaims(upkJWK, map[string]any{})
	require.NoError(t, err)
	cicHash, err := cic.Hash()
	require.NoError(t, err)

	claims := map[string]any{
		"iss":   i.srv.URL,
		"nonce": string(cicHash),
	}
	for k, v := range extraClaims {
		claims[k] = v
	}
	idt := i.signIDToken(t, claims)
	cicToken, err := cic.Sign(userKey, jose.ES256, idt)
	require.NoError(t, err)
	pkt, err := pktoken.New(idt, cicToken)
	require.NoError(t, err)
	return pkt, userKey
}

func makeRefreshedSSHArgs(t *testing.T, pkt *pktoken.PKToken, key *ecdsa.PrivateKey, principals []string) (string, string) {
	t.Helper()
	cert, err := sshcert.New(pkt, nil, principals)
	require.NoError(t, err)
	sshSigner, err := ssh.NewSignerFromSigner(key)
	require.NoError(t, err)
	mas, err := ssh.NewSignerWithAlgorithms(sshSigner.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoECDSA256})
	require.NoError(t, err)
	sshCert, err := cert.SignCert(mas)
	require.NoError(t, err)
	line := ssh.MarshalAuthorizedKey(sshCert)
	fields := strings.SplitN(strings.TrimSpace(string(line)), " ", 2)
	return fields[0], fields[1]
}

func TestAuthorizedKeysCommand_OIDCRefreshedUsesFreshClaims(t *testing.T) {
	t.Parallel()
	idp := newRefreshedTestIdP(t)
	now := time.Now()
	const clientID = "client-refreshed"

	ppRefreshed := &policy.ProviderPolicy{}
	ppRefreshed.AddRow(policy.ProvidersRow{
		Issuer:           idp.srv.URL,
		ClientID:         clientID,
		ExpirationPolicy: "oidc_refreshed",
	})
	refreshedVerifier, err := ppRefreshed.CreateVerifier(discover.DiscoveryCacheConfig{})
	require.NoError(t, err)

	t.Run("RogueFreshTokenRejected", func(t *testing.T) {
		pkt, key := idp.mintPKToken(t, map[string]any{
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Add(-48 * time.Hour).Unix(),
			"exp":    now.Add(-47 * time.Hour).Unix(),
		})
		rogue := newRefreshedTestIdP(t)
		pkt.FreshIDToken = rogue.signIDToken(t, map[string]any{
			"iss":    idp.srv.URL,
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Add(-time.Minute).Unix(),
			"exp":    now.Add(time.Hour).Unix(),
		})

		pol, _ := policy.FromTable([]byte("root oidc:groups:prod-admins "+idp.srv.URL+"\n"), "/etc/opk/auth_id")
		enf := &policy.Enforcer{PolicyLoader: refreshedTestPolicyLoader{p: pol}}
		v := &VerifyCmd{PktVerifier: *refreshedVerifier, CheckPolicy: enf.CheckPolicy}

		keyType, certB64 := makeRefreshedSSHArgs(t, pkt, key, []string{"root"})
		_, err := v.AuthorizedKeysCommand(context.Background(), "root", keyType, certB64, nil)
		require.Error(t, err)
	})

	t.Run("ActiveGroupRetainedInFreshTokenAllowed", func(t *testing.T) {
		pkt, key := idp.mintPKToken(t, map[string]any{
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Add(-48 * time.Hour).Unix(),
			"exp":    now.Add(-47 * time.Hour).Unix(),
		})
		pkt.FreshIDToken = idp.signIDToken(t, map[string]any{
			"iss":    idp.srv.URL,
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Add(-time.Minute).Unix(),
			"exp":    now.Add(time.Hour).Unix(),
		})

		pol, _ := policy.FromTable([]byte("root oidc:groups:prod-admins "+idp.srv.URL+"\n"), "/etc/opk/auth_id")
		enf := &policy.Enforcer{PolicyLoader: refreshedTestPolicyLoader{p: pol}}
		v := &VerifyCmd{PktVerifier: *refreshedVerifier, CheckPolicy: enf.CheckPolicy}

		keyType, certB64 := makeRefreshedSSHArgs(t, pkt, key, []string{"root"})
		authLine, err := v.AuthorizedKeysCommand(context.Background(), "root", keyType, certB64, nil)
		require.NoError(t, err)
		require.Contains(t, authLine, `cert-authority,principals="root"`)
	})

	t.Run("RevokedGroupInFreshTokenDenied", func(t *testing.T) {
		pkt, key := idp.mintPKToken(t, map[string]any{
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Add(-48 * time.Hour).Unix(),
			"exp":    now.Add(-47 * time.Hour).Unix(),
		})
		pkt.FreshIDToken = idp.signIDToken(t, map[string]any{
			"iss":    idp.srv.URL,
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"interns"},
			"iat":    now.Add(-time.Minute).Unix(),
			"exp":    now.Add(time.Hour).Unix(),
		})

		pol, _ := policy.FromTable([]byte("root oidc:groups:prod-admins "+idp.srv.URL+"\n"), "/etc/opk/auth_id")
		enf := &policy.Enforcer{PolicyLoader: refreshedTestPolicyLoader{p: pol}}
		v := &VerifyCmd{PktVerifier: *refreshedVerifier, CheckPolicy: enf.CheckPolicy}

		keyType, certB64 := makeRefreshedSSHArgs(t, pkt, key, []string{"root"})
		authLine, err := v.AuthorizedKeysCommand(context.Background(), "root", keyType, certB64, nil)
		require.Error(t, err, "expected denial when prod-admins was removed in FreshIDToken, got %q", authLine)
		require.Empty(t, authLine)
	})

	t.Run("DenyEmailsEnforcedOnFreshTokenEmailAndEmptyEmail", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			freshClaims map[string]any
			wantErr     string
		}{
			{
				name: "denied email in FreshIDToken",
				freshClaims: map[string]any{
					"iss":   idp.srv.URL,
					"aud":   clientID,
					"sub":   "bob-sub",
					"email": "bob-suspended@example.com",
					"iat":   now.Add(-time.Minute).Unix(),
					"exp":   now.Add(time.Hour).Unix(),
				},
				wantErr: "denied email",
			},
			{
				name: "omitted email in FreshIDToken",
				freshClaims: map[string]any{
					"iss": idp.srv.URL,
					"aud": clientID,
					"sub": "bob-sub",
					"iat": now.Add(-time.Minute).Unix(),
					"exp": now.Add(time.Hour).Unix(),
				},
				wantErr: "email claim is empty",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				pkt, key := idp.mintPKToken(t, map[string]any{
					"aud":   clientID,
					"sub":   "bob-sub",
					"email": "bob@example.com",
					"iat":   now.Add(-48 * time.Hour).Unix(),
					"exp":   now.Add(-47 * time.Hour).Unix(),
				})
				pkt.FreshIDToken = idp.signIDToken(t, tc.freshClaims)

				pol, _ := policy.FromTable([]byte("root bob-sub "+idp.srv.URL+"\n"), "/etc/opk/auth_id")
				enf := &policy.Enforcer{PolicyLoader: refreshedTestPolicyLoader{p: pol}}
				v := &VerifyCmd{
					PktVerifier: *refreshedVerifier,
					CheckPolicy: enf.CheckPolicy,
					denyList:    policy.DenyList{Emails: []string{"bob-suspended@example.com"}},
				}

				keyType, certB64 := makeRefreshedSSHArgs(t, pkt, key, []string{"root"})
				authLine, err := v.AuthorizedKeysCommand(context.Background(), "root", keyType, certB64, nil)
				require.ErrorContains(t, err, tc.wantErr)
				require.Empty(t, authLine)
			})
		}
	})

	t.Run("PluginEnvVarsUseVerifiedFreshToken", func(t *testing.T) {
		freshExp := now.Add(time.Hour).Unix()
		pkt, key := idp.mintPKToken(t, map[string]any{
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice-old@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Add(-48 * time.Hour).Unix(),
			"exp":    now.Add(-47 * time.Hour).Unix(),
		})
		pkt.FreshIDToken = idp.signIDToken(t, map[string]any{
			"iss":    idp.srv.URL,
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice-new@example.com",
			"groups": []string{"interns"},
			"iat":    now.Add(-time.Minute).Unix(),
			"exp":    freshExp,
		})

		var capturedEnv map[string]string
		v := &VerifyCmd{
			PktVerifier: *refreshedVerifier,
			CheckPolicy: func(username string, verifiedPkt *pktoken.PKToken, userInfo string, certB64 string, keyType string, denyList policy.DenyList, extraArgs []string) error {
				var envErr error
				capturedEnv, envErr = plugins.PopulatePluginEnvVars(verifiedPkt, userInfo, username, certB64, keyType, extraArgs)
				return envErr
			},
		}

		keyType, certB64 := makeRefreshedSSHArgs(t, pkt, key, []string{"alice"})
		_, err := v.AuthorizedKeysCommand(context.Background(), "alice", keyType, certB64, nil)
		require.NoError(t, err)
		require.Equal(t, "alice-new@example.com", capturedEnv["OPKSSH_PLUGIN_EMAIL"])
		require.Equal(t, `["interns"]`, capturedEnv["OPKSSH_PLUGIN_GROUPS"])
		require.Equal(t, fmt.Sprintf("%d", freshExp), capturedEnv["OPKSSH_PLUGIN_EXP"])
		require.Equal(t, string(pkt.FreshIDToken), capturedEnv["OPKSSH_PLUGIN_IDT"])

		decodedPayload, err := base64.StdEncoding.DecodeString(capturedEnv["OPKSSH_PLUGIN_PAYLOAD"])
		require.NoError(t, err)
		require.Contains(t, string(decodedPayload), `"interns"`)
		require.NotContains(t, string(decodedPayload), `"prod-admins"`)
	})

	t.Run("UnverifiedFreshTokenIgnoredUnderNonRefreshedPolicy", func(t *testing.T) {
		pp24h := &policy.ProviderPolicy{}
		pp24h.AddRow(policy.ProvidersRow{
			Issuer:           idp.srv.URL,
			ClientID:         clientID,
			ExpirationPolicy: "24h",
		})
		verifier24h, err := pp24h.CreateVerifier(discover.DiscoveryCacheConfig{})
		require.NoError(t, err)

		pkt, key := idp.mintPKToken(t, map[string]any{
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"interns"},
			"iat":    now.Add(-time.Minute).Unix(),
			"exp":    now.Add(time.Hour).Unix(),
		})
		rogue := newRefreshedTestIdP(t)
		pkt.FreshIDToken = rogue.signIDToken(t, map[string]any{
			"iss":    idp.srv.URL,
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Unix(),
			"exp":    now.Add(2 * time.Hour).Unix(),
		})

		pol, _ := policy.FromTable([]byte("root oidc:groups:prod-admins "+idp.srv.URL+"\n"), "/etc/opk/auth_id")
		enf := &policy.Enforcer{PolicyLoader: refreshedTestPolicyLoader{p: pol}}
		v := &VerifyCmd{PktVerifier: *verifier24h, CheckPolicy: enf.CheckPolicy}

		keyType, certB64 := makeRefreshedSSHArgs(t, pkt, key, []string{"root"})
		authLine, err := v.AuthorizedKeysCommand(context.Background(), "root", keyType, certB64, nil)
		require.Error(t, err, "forged FreshIDToken under 24h policy must never authorize prod-admins, got %q", authLine)
		require.Empty(t, authLine)
	})

	t.Run("UnwrappedVerifierRejectsPresentFreshToken", func(t *testing.T) {
		opts := providers.GetDefaultGoogleOpOptions()
		opts.Issuer = idp.srv.URL
		opts.ClientID = clientID
		opts.HttpClient = policy.NewProviderHTTPClient()
		unwrappedVerifier, err := verifier.New(
			providers.NewGoogleOpWithOptions(opts),
			verifier.WithExpirationPolicy(verifier.ExpirationPolicies.NEVER_EXPIRE),
		)
		require.NoError(t, err)

		pkt, key := idp.mintPKToken(t, map[string]any{
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"interns"},
			"iat":    now.Add(-time.Minute).Unix(),
			"exp":    now.Add(time.Hour).Unix(),
		})
		rogue := newRefreshedTestIdP(t)
		pkt.FreshIDToken = rogue.signIDToken(t, map[string]any{
			"iss":    idp.srv.URL,
			"aud":    clientID,
			"sub":    "alice-sub",
			"email":  "alice@example.com",
			"groups": []string{"prod-admins"},
			"iat":    now.Unix(),
			"exp":    now.Add(2 * time.Hour).Unix(),
		})

		policyCalled := false
		v := &VerifyCmd{
			PktVerifier: *unwrappedVerifier,
			CheckPolicy: func(string, *pktoken.PKToken, string, string, string, policy.DenyList, []string) error {
				policyCalled = true
				return nil
			},
		}

		keyType, certB64 := makeRefreshedSSHArgs(t, pkt, key, []string{"root"})
		authLine, err := v.AuthorizedKeysCommand(context.Background(), "root", keyType, certB64, nil)
		require.ErrorContains(t, err, "without verification tracking")
		require.Empty(t, authLine)
		require.False(t, policyCalled, "CheckPolicy must not run when FreshIDToken cannot be confirmed verified")
	})
}
