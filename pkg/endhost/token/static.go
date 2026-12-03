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
	"os"
	"strings"

	"github.com/scionproto/scion/pkg/private/serrors"
)

var _ Provider = staticProvider("")

type staticProvider string

// Static returns a Provider that always returns the given token.
func Static(token string) Provider {
	return staticProvider(token)
}

func (t staticProvider) Token(context.Context) (string, error) { return string(t), nil }
func (staticProvider) Invalidate() error                       { return nil }
func (staticProvider) Close() error                            { return nil }

// FromEnv returns a static Provider with the token found in the
// SCION_ENDHOST_API_TOKEN environment variable. If the variable is unset or
// empty, an error wrapping [ErrNotConfigured] is returned.
func FromEnv() (Provider, error) {
	tok := strings.TrimSpace(os.Getenv(EnvToken))
	if tok == "" {
		return nil, serrors.Wrap("environment variable not set", ErrNotConfigured,
			"var", EnvToken)
	}
	return Static(tok), nil
}
