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
	"errors"
)

// Chain returns the Provider of the first configured source. Sources that
// return an error wrapping [ErrNotConfigured] are skipped; any other error is
// returned immediately. If no source is configured, an error wrapping
// [ErrNotConfigured] is returned.
func Chain(sources ...Source) (Provider, error) {
	for _, s := range sources {
		p, err := s()
		if errors.Is(err, ErrNotConfigured) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return p, nil
	}
	return nil, ErrNotConfigured
}

// Default returns the token Provider configured in the environment. See the
// package documentation for the consulted variables and their precedence.
// If no token source is configured, an error wrapping [ErrNotConfigured] is
// returned; callers that support unauthenticated access should treat this
// case as "no token".
func Default() (Provider, error) {
	return Chain(FromEnv, FromEnvFile, FromEnvURL)
}
