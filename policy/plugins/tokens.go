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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/openpubkey/openpubkey/oidc"
	"github.com/openpubkey/openpubkey/pktoken"
)

// EffectiveIDToken returns the decoded JSON payload and compact JWT bytes that
// carry the current identity claims for pkt. When a verified refreshed ID token
// is present on pkt (under the oidc_refreshed policy), its payload and compact
// JWT supersede the original (potentially expired) ID token.
func EffectiveIDToken(pkt *pktoken.PKToken) ([]byte, []byte, error) {
	if len(pkt.FreshIDToken) == 0 {
		return pkt.Payload, pkt.OpToken, nil
	}
	_, payloadB64, _, err := oidc.SplitCompact(pkt.FreshIDToken)
	if err != nil {
		return nil, nil, fmt.Errorf("error parsing refreshed ID token: %w", err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(string(payloadB64))
	if err != nil {
		payload, err = base64.URLEncoding.DecodeString(string(payloadB64))
		if err != nil {
			return nil, nil, fmt.Errorf("error decoding refreshed ID token payload: %w", err)
		}
	}
	return payload, pkt.FreshIDToken, nil
}

func PopulatePluginEnvVars(pkt *pktoken.PKToken, userInfoJson string, principal string, sshCert string, keyType string, extraArgs []string) (map[string]string, error) {
	pktCom, err := pkt.Compact()
	if err != nil {
		return nil, err
	}

	cicClaims, err := pkt.GetCicValues()
	if err != nil {
		return nil, err
	}
	upkJwk := cicClaims.PublicKey()
	upkJson, err := json.Marshal(upkJwk)
	if err != nil {
		return nil, err
	}
	upkB64 := base64.StdEncoding.EncodeToString(upkJson)

	type Claims struct {
		Issuer        string        `json:"iss"`
		Sub           string        `json:"sub"`
		Email         string        `json:"email"`
		EmailVerified EmailVerified `json:"email_verified"`
		Aud           Audience      `json:"aud"`
		Exp           *int64        `json:"exp"`
		Nbf           *int64        `json:"nbf"`
		Iat           *int64        `json:"iat"`
		Jti           string        `json:"jti"`
		Groups        *[]string     `json:"groups"`
	}
	effectivePayload, effectiveIDT, err := EffectiveIDToken(pkt)
	if err != nil {
		return nil, err
	}

	var claims Claims
	if err := json.Unmarshal(effectivePayload, &claims); err != nil {
		return nil, fmt.Errorf("error unmarshalling pk token payload: %w", err)
	}

	groupsStr := ""
	if claims.Groups != nil {
		groupsJSON, err := json.Marshal(*claims.Groups)
		if err != nil {
			return nil, fmt.Errorf("error marshalling groups claim: %w", err)
		}
		groupsStr = string(groupsJSON)
	}

	emailVerifiedStr := string(claims.EmailVerified)

	expStr := ""
	if claims.Exp != nil {
		expStr = fmt.Sprintf("%d", *claims.Exp)
	}

	nbfStr := ""
	if claims.Nbf != nil {
		nbfStr = fmt.Sprintf("%d", *claims.Nbf)
	}

	iatStr := ""
	if claims.Iat != nil {
		iatStr = fmt.Sprintf("%d", *claims.Iat)
	}

	extraArgsStr := ""
	if len(extraArgs) > 0 {
		extraArgsJson, err := json.Marshal(extraArgs)
		if err != nil {
			return nil, err
		}

		extraArgsStr = string(extraArgsJson)
	}

	tokens := map[string]string{
		"OPKSSH_PLUGIN_U": principal,
		"OPKSSH_PLUGIN_K": sshCert,
		"OPKSSH_PLUGIN_T": keyType,

		"OPKSSH_PLUGIN_ISS":            claims.Issuer,
		"OPKSSH_PLUGIN_SUB":            claims.Sub,
		"OPKSSH_PLUGIN_EMAIL":          claims.Email,
		"OPKSSH_PLUGIN_EMAIL_VERIFIED": emailVerifiedStr,
		"OPKSSH_PLUGIN_AUD":            string(claims.Aud),
		"OPKSSH_PLUGIN_EXP":            expStr,
		"OPKSSH_PLUGIN_NBF":            nbfStr,
		"OPKSSH_PLUGIN_IAT":            iatStr,
		"OPKSSH_PLUGIN_JTI":            claims.Jti,
		"OPKSSH_PLUGIN_GROUPS":         groupsStr,

		"OPKSSH_PLUGIN_PAYLOAD":  string(b64(string(effectivePayload))), // base64-encoded ID Token payload
		"OPKSSH_PLUGIN_UPK":      string(upkB64),                        // base64-encoded JWK of the user's public key
		"OPKSSH_PLUGIN_PKT":      string(pktCom),                        // compact-encoded PK Token
		"OPKSSH_PLUGIN_IDT":      string(effectiveIDT),                  // compact-encoded ID Token
		"OPKSSH_PLUGIN_USERINFO": userInfoJson,                          // what the userinfo endpoint returned if an access token was supplied (by default this the empty string)

		"OPKSSH_PLUGIN_EXTRA_ARGS": extraArgsStr,
	}

	return tokens, nil
}

// EmailVerified holds the email_verified claim. It should be a bool, but some
// OPs send it as a string ("true"), so accept either rather than failing the
// whole payload. See https://github.com/oauth2-proxy/oauth2-proxy/issues/629.
// A bool, and a string that parses as one, are normalized to "true"/"false".
// Any other string is passed through verbatim so the plugin can decide.
type EmailVerified string

func (e *EmailVerified) UnmarshalJSON(data []byte) error {
	var b bool
	if err := json.Unmarshal(data, &b); err == nil {
		*e = EmailVerified(strconv.FormatBool(b))
		return nil
	}

	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		if b, err := strconv.ParseBool(s); err == nil {
			*e = EmailVerified(strconv.FormatBool(b))
		} else {
			*e = EmailVerified(s)
		}
		return nil
	}

	return fmt.Errorf("email_verified claim must be a bool or a string, got %s", strings.TrimSpace(string(data)))
}

type Audience string

func (a *Audience) UnmarshalJSON(data []byte) error {
	var multi []string
	if err := json.Unmarshal(data, &multi); err == nil {
		audJSON, err := json.Marshal(multi)
		if err != nil {
			return err
		}
		*a = Audience(string(audJSON))
		return nil
	}

	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = Audience(single)
		return nil
	} else {
		return err
	}

}
