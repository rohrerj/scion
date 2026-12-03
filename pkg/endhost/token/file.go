// Copyright 2026 ETH Zurich
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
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

// FromFile returns a Provider that reads the token from the given file.
// Leading and trailing white space is ignored. The file is read on the first
// Token call and cached; it is read again only after Invalidate or when the
// cached token (a JWT) is about to expire. This allows the token to be
// rotated externally.
func FromFile(path string) Provider {
	return FromFunc(func(context.Context) (string, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", serrors.Wrap("reading token file", err, "path", path)
		}
		tok := strings.TrimSpace(string(raw))
		if tok == "" {
			return "", serrors.New("token file is empty", "path", path)
		}
		return tok, nil
	})
}

// FromEnvFile returns a Provider reading the token from the file named by the
// SCION_ENDHOST_API_TOKEN_FILE environment variable. If the variable is unset
// or empty, an error wrapping [ErrNotConfigured] is returned. It is refused in
// setuid/setgid processes.
func FromEnvFile() (Provider, error) {
	path := os.Getenv(EnvTokenFile)
	if path == "" {
		return nil, serrors.Wrap("environment variable not set", ErrNotConfigured,
			"var", EnvTokenFile)
	}
	if err := checkEnvAllowed(EnvTokenFile); err != nil {
		return nil, err
	}
	return FromFile(path), nil
}
