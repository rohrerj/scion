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

// Package token provides access tokens for authenticating against an endhost
// API server.
//
// Most applications should use [Default], which discovers a token source from
// the environment (in this order):
//
//   - SCION_ENDHOST_API_TOKEN: the token itself.
//   - SCION_ENDHOST_API_TOKEN_FILE: a file containing the token. Externally
//     rotated tokens (e.g., Kubernetes projected service account tokens) are
//     picked up on refresh.
//   - SCION_ENDHOST_API_TOKEN_URL: a URL (https, or http to a loopback address)
//     from which the token is fetched with GET, e.g., a local token agent.
//
// # Security
//
// These variables are trusted configuration: whoever can set them can make
// the process read files or contact endpoints with the privileges of the
// process, and the obtained token is sent to the endhost API. Make sure they
// cannot be controlled by less privileged users, e.g., through sudo's
// env_keep or shared environment files of services. The file and URL
// variables are refused in setuid/setgid processes. Privileged services
// should prefer a root-owned token file or configure the provider in code.
//
// Note that a token endpoint on a loopback address is reachable by every
// process on the host, including those of other users. Local token agents
// on multi-user hosts must authenticate their callers themselves, or tokens
// should be provided through a file with restrictive permissions instead.
//
// # Caching
//
// All providers cache the token, so calling Token repeatedly causes no I/O.
// A token is fetched on the first Token call. If the provider knows the
// token's expiry (a JWT with an "exp" claim), it refreshes the token itself
// once the remaining validity drops below [MinValidity]. Otherwise, it keeps
// returning the cached token until Invalidate is called; the endhost client
// does so when the server rejects the token with 401 Unauthorized.
//
// Custom token sources can get the same behavior with [FromFunc]. The
// building blocks ([Static], [FromFile], [FromURL], [FromFunc], [Chain])
// can be combined freely.
package token

import (
	"context"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// Environment variables consulted by [Default].
const (
	EnvToken     = "SCION_ENDHOST_API_TOKEN"
	EnvTokenFile = "SCION_ENDHOST_API_TOKEN_FILE"
	EnvTokenURL  = "SCION_ENDHOST_API_TOKEN_URL"
)

// ErrNotConfigured is returned by a [Source] if the token source it represents
// is not configured, e.g., because the corresponding environment variable is
// not set. [Chain] skips such sources.
var ErrNotConfigured = serrors.New("token source not configured")

// Provider provides access tokens for the endhost API.
//
// Implementations must be safe for concurrent use.
type Provider interface {
	// Token returns a valid access token. It refreshes the token when necessary.
	// The returned token must have sufficient remaining validity to be used by the caller.
	Token(context.Context) (string, error)
	// Invalidate marks the current token as unusable, forcing the next Token()
	// call to obtain a replacement. It is called, e.g., when the server rejects
	// the token.
	Invalidate() error
	// Close releases resources owned by the provider.
	Close() error
}

// Source constructs a Provider. It returns an error wrapping
// [ErrNotConfigured] if the source is not configured.
type Source func() (Provider, error)
