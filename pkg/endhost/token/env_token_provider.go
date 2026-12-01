// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package token

import (
	"context"
	"fmt"
	"os"

	"github.com/scionproto/scion/pkg/private/serrors"
)

const EndhostApiToken string = "SCION_ENDHOST_API_TOKEN"

type EnvTokenProvider struct {
	token string
}

// ProviderFromEnvironment returns a TokenProvider that loads a token from the
// environment variable SCION_ENDHOST_API_TOKEN.
func ProviderFromEnvironment() (*EnvTokenProvider, error) {
	token, found := os.LookupEnv(EndhostApiToken)
	if !found {
		return nil, serrors.New(fmt.Sprintf("env variable not set: %s", EndhostApiToken))
	}
	return &EnvTokenProvider{
		token: token,
	}, nil
}

// Token returns the token provided by the environment.
func (t *EnvTokenProvider) Token(context.Context) (string, error) {
	return t.token, nil
}

// The Invalidate function of EnvTokenProvider is a no op.
func (t *EnvTokenProvider) Invalidate(context.Context) error {
	return nil
}

// The Close function of EnvTokenProvider is a no op.
func (t *EnvTokenProvider) Close() error {
	return nil
}
