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
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/scionproto/scion/pkg/private/serrors"
)

const (
	// URLTimeout bounds a single token request of FromURL.
	URLTimeout = 30 * time.Second
	// maxTokenSize bounds the size of a token response.
	maxTokenSize = 64 << 10
)

// FromURL returns a Provider that fetches the token with an HTTP GET request
// from the given URL, e.g., a local token agent. The trimmed response body of
// a 200 OK response is used as token. Redirects are not followed.
//
// The URL must use HTTPS or plain HTTP to a loopback address (see
// [ConfidentialURL]). The token is fetched on the first Token call and again
// only after Invalidate or when the cached token (a JWT) is about to expire.
func FromURL(rawURL string) (Provider, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, serrors.Wrap("parsing token URL", err)
	}
	if !ConfidentialURL(u) {
		return nil, serrors.New("token URL must use https or http to a loopback address",
			"url", rawURL)
	}
	client := &http.Client{
		Timeout: URLTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return FromFunc(func(ctx context.Context) (string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return "", serrors.Wrap("creating token request", err)
		}
		resp, err := client.Do(req)
		if err != nil {
			return "", serrors.Wrap("fetching token", err, "url", rawURL)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenSize))
		if err != nil {
			return "", serrors.Wrap("reading token response", err, "url", rawURL)
		}
		if resp.StatusCode != http.StatusOK {
			return "", serrors.New("token endpoint returned error", "url", rawURL,
				"status", resp.Status, "body", truncate(strings.TrimSpace(string(body)), 1024))
		}
		tok := strings.TrimSpace(string(body))
		if tok == "" {
			return "", serrors.New("token endpoint returned empty token", "url", rawURL)
		}
		return tok, nil
	}), nil
}

// FromEnvURL returns a Provider fetching the token from the URL in the
// SCION_ENDHOST_API_TOKEN_URL environment variable (see [FromURL]). If the
// variable is unset or empty, an error wrapping [ErrNotConfigured] is
// returned. It is refused in setuid/setgid processes.
func FromEnvURL() (Provider, error) {
	rawURL := os.Getenv(EnvTokenURL)
	if rawURL == "" {
		return nil, serrors.Wrap("environment variable not set", ErrNotConfigured,
			"var", EnvTokenURL)
	}
	if err := checkEnvAllowed(EnvTokenURL); err != nil {
		return nil, err
	}
	return FromURL(rawURL)
}
