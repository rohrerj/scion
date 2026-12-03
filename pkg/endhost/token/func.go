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
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwt"
)

// MinValidity is the minimum remaining validity a token with a known expiry
// must have to be returned from the cache. Tokens that expire sooner are
// refreshed proactively.
const MinValidity = 30 * time.Second

var _ Provider = (*funcProvider)(nil)

// funcProvider implements the caching behavior shared by all fetching
// providers:
//
//   - The first Token call fetches the token; subsequent calls return the
//     cached token without any I/O.
//   - If the token is a JWT with an "exp" claim and its remaining validity
//     drops below MinValidity, the provider invalidates it itself and fetches
//     a new one.
//   - If the expiry is unknown, the cached token is returned until Invalidate
//     is called (by the endhost client when the server rejects the token).
type funcProvider struct {
	fetch func(context.Context) (string, error)
	now   func() time.Time

	mtx    sync.Mutex
	token  string
	expiry time.Time // zero if unknown
	valid  bool
}

// FromFunc returns a Provider that obtains tokens by calling fetch and caches
// them.. fetch is only called on the first Token call, after Invalidate,
// or when the cached token is about to expire.
func FromFunc(fetch func(context.Context) (string, error)) Provider {
	return &funcProvider{fetch: fetch, now: time.Now}
}

func (p *funcProvider) Token(ctx context.Context) (string, error) {
	// Holding the lock while fetching ensures that concurrent callers trigger
	// only a single fetch.
	p.mtx.Lock()
	defer p.mtx.Unlock()

	if p.valid && (p.expiry.IsZero() || p.expiry.Sub(p.now()) > MinValidity) {
		return p.token, nil
	}
	p.valid = false
	tok, err := p.fetch(ctx)
	if err != nil {
		return "", err
	}
	// If the fresh token already expires within MinValidity, it is still
	// returned (the server decides whether it is accepted), but the next call
	// fetches again.
	p.token, p.valid = tok, true
	p.expiry, _ = JWTExpiry(tok)
	return tok, nil
}

func (p *funcProvider) Invalidate() error {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	p.valid = false
	return nil
}

func (p *funcProvider) Close() error { return nil }

// JWTExpiry extracts the "exp" claim of a JWT without verifying or validating
// the token. It returns false if tok is not a JWT or does not contain an
// "exp" claim.
func JWTExpiry(tok string) (time.Time, bool) {
	parsed, err := jwt.ParseInsecure([]byte(tok))
	if err != nil {
		return time.Time{}, false
	}
	return parsed.Expiration()
}
