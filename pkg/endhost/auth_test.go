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

package endhost

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rotatingProvider returns tokens[i] and advances i on Invalidate.
type rotatingProvider struct {
	mtx         sync.Mutex
	tokens      []string
	i           int
	invalidated int
}

func (p *rotatingProvider) Token(context.Context) (string, error) {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	return p.tokens[p.i], nil
}

func (p *rotatingProvider) Invalidate() error {
	p.mtx.Lock()
	defer p.mtx.Unlock()
	p.invalidated++
	if p.i < len(p.tokens)-1 {
		p.i++
	}
	return nil
}

func (p *rotatingProvider) Close() error { return nil }

func TestAuthTransportRetriesOn401(t *testing.T) {
	var seen []string
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(b))
		if r.Header.Get("Authorization") != "Bearer good" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Run("refreshes rejected token", func(t *testing.T) {
		seen, bodies = nil, nil
		tp := &rotatingProvider{tokens: []string{"stale", "good"}}
		client := &http.Client{Transport: &authTransport{tokenProvider: tp, base: http.DefaultTransport}}
		resp, err := client.Post(srv.URL, "text/plain", strings.NewReader("payload"))
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, []string{"Bearer stale", "Bearer good"}, seen)
		assert.Equal(t, []string{"payload", "payload"}, bodies)
		assert.Equal(t, 1, tp.invalidated)
	})

	t.Run("no retry with unchanged token", func(t *testing.T) {
		seen, bodies = nil, nil
		tp := &rotatingProvider{tokens: []string{"bad"}}
		client := &http.Client{Transport: &authTransport{tokenProvider: tp, base: http.DefaultTransport}}
		resp, err := client.Get(srv.URL)
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
		assert.Equal(t, []string{"Bearer bad"}, seen)
	})

	t.Run("refuses cleartext to remote host", func(t *testing.T) {
		tp := &rotatingProvider{tokens: []string{"good"}}
		client := &http.Client{Transport: &authTransport{tokenProvider: tp, base: http.DefaultTransport}}
		_, err := client.Get("http://192.0.2.1/")
		assert.ErrorContains(t, err, "insecure connection")
	})

	t.Run("no token provider sends no authorization header", func(t *testing.T) {
		seen, bodies = nil, nil
		client := &http.Client{Transport: &authTransport{base: http.DefaultTransport}}
		resp, err := client.Get(srv.URL)
		require.NoError(t, err)
		resp.Body.Close()
		assert.Equal(t, []string{""}, seen)
	})
}
