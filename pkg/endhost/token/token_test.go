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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func makeJWT(t *testing.T, exp time.Time) string {
	t.Helper()
	tok, err := jwt.NewBuilder().Subject("x").Expiration(exp).Build()
	require.NoError(t, err)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), []byte("test-key")))
	require.NoError(t, err)
	return string(signed)
}

// countingFetch returns tokens[i] on the i-th call (repeating the last one).
type countingFetch struct {
	tokens []string
	calls  int
}

func (f *countingFetch) fetch(context.Context) (string, error) {
	tok := f.tokens[min(f.calls, len(f.tokens)-1)]
	f.calls++
	return tok, nil
}

func TestJWTExpiry(t *testing.T) {
	exp := time.Unix(1_900_000_000, 0)
	got, ok := JWTExpiry(makeJWT(t, exp))
	require.True(t, ok)
	assert.True(t, exp.Equal(got))

	_, ok = JWTExpiry("opaque-token")
	assert.False(t, ok)
	_, ok = JWTExpiry("a.b.c")
	assert.False(t, ok)
}

func TestFromFunc(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_000_000, 0)

	t.Run("opaque token cached until invalidated", func(t *testing.T) {
		f := &countingFetch{tokens: []string{"a", "b"}}
		p := FromFunc(f.fetch)
		for range 3 {
			tok, err := p.Token(ctx)
			require.NoError(t, err)
			assert.Equal(t, "a", tok)
		}
		assert.Equal(t, 1, f.calls)
		require.NoError(t, p.Invalidate())
		tok, err := p.Token(ctx)
		require.NoError(t, err)
		assert.Equal(t, "b", tok)
		assert.Equal(t, 2, f.calls)
	})

	t.Run("jwt refreshed before expiry", func(t *testing.T) {
		first, second := makeJWT(t, now.Add(2*time.Minute)), makeJWT(t, now.Add(time.Hour))
		f := &countingFetch{tokens: []string{first, second}}
		p := FromFunc(f.fetch).(*funcProvider)
		p.now = func() time.Time { return now }

		tok, _ := p.Token(ctx)
		assert.Equal(t, first, tok)
		tok, _ = p.Token(ctx)
		assert.Equal(t, first, tok)
		assert.Equal(t, 1, f.calls)

		now = now.Add(2*time.Minute - MinValidity/2)
		tok, _ = p.Token(ctx)
		assert.Equal(t, second, tok)
		assert.Equal(t, 2, f.calls)
	})

	t.Run("fetch error is not cached", func(t *testing.T) {
		calls := 0
		p := FromFunc(func(context.Context) (string, error) {
			calls++
			if calls == 1 {
				return "", assert.AnError
			}
			return "ok", nil
		})
		_, err := p.Token(ctx)
		assert.Error(t, err)
		tok, err := p.Token(ctx)
		require.NoError(t, err)
		assert.Equal(t, "ok", tok)
	})
}

func TestFromFile(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "token")
	p := FromFile(path)

	_, err := p.Token(ctx)
	assert.Error(t, err)

	require.NoError(t, os.WriteFile(path, []byte("first\n"), 0o600))
	tok, err := p.Token(ctx)
	require.NoError(t, err)
	assert.Equal(t, "first", tok)

	// The file is not re-read while the cached token is valid.
	require.NoError(t, os.WriteFile(path, []byte("second\n"), 0o600))
	tok, err = p.Token(ctx)
	require.NoError(t, err)
	assert.Equal(t, "first", tok)

	require.NoError(t, p.Invalidate())
	tok, err = p.Token(ctx)
	require.NoError(t, err)
	assert.Equal(t, "second", tok)

	require.NoError(t, os.WriteFile(path, []byte("  \n"), 0o600))
	require.NoError(t, p.Invalidate())
	_, err = p.Token(ctx)
	assert.Error(t, err)
}

func TestDefault(t *testing.T) {
	ctx := context.Background()
	t.Setenv(EnvToken, "")
	t.Setenv(EnvTokenFile, "")
	t.Setenv(EnvTokenURL, "")

	_, err := Default()
	assert.ErrorIs(t, err, ErrNotConfigured)

	path := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(path, []byte("from-file"), 0o600))
	t.Setenv(EnvTokenFile, path)
	p, err := Default()
	require.NoError(t, err)
	tok, err := p.Token(ctx)
	require.NoError(t, err)
	assert.Equal(t, "from-file", tok)

	// The token variable takes precedence over the file.
	t.Setenv(EnvToken, "from-env")
	p, err = Default()
	require.NoError(t, err)
	tok, err = p.Token(ctx)
	require.NoError(t, err)
	assert.Equal(t, "from-env", tok)
}

func TestConfidentialURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://example.org/token":  true,
		"http://localhost:8080/":     true,
		"http://127.0.0.1:8080/":     true,
		"http://[::1]:8080/":         true,
		"http://example.org/token":   false,
		"http://192.0.2.1/token":     false,
		"ftp://localhost/token":      false,
		"http://localhost.evil.org/": false,
	} {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		assert.Equal(t, want, ConfidentialURL(u), raw)
	}
}

func TestFromURL(t *testing.T) {
	ctx := context.Background()
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		switch r.URL.Path {
		case "/token":
			fmt.Fprintf(w, "token-%d\n", calls)
		case "/redirect":
			http.Redirect(w, r, "/token", http.StatusFound)
		default:
			http.Error(w, "nope", http.StatusForbidden)
		}
	}))
	defer srv.Close()

	p, err := FromURL(srv.URL + "/token")
	require.NoError(t, err)
	for range 3 {
		tok, err := p.Token(ctx)
		require.NoError(t, err)
		assert.Equal(t, "token-1", tok)
	}
	require.NoError(t, p.Invalidate())
	tok, err := p.Token(ctx)
	require.NoError(t, err)
	assert.Equal(t, "token-2", tok)

	for _, path := range []string{"/redirect", "/forbidden"} {
		p, err := FromURL(srv.URL + path)
		require.NoError(t, err)
		_, err = p.Token(ctx)
		assert.Error(t, err, path)
	}

	_, err = FromURL("http://example.org/token")
	assert.Error(t, err)
}
