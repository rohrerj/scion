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
	"net"
	"net/url"
	"os"

	"github.com/scionproto/scion/pkg/private/serrors"
)

// ConfidentialURL reports whether u protects a bearer token in transit, i.e.,
// whether it uses HTTPS or plain HTTP to a loopback address.
func ConfidentialURL(u *url.URL) bool {
	switch u.Scheme {
	case "https":
		return true
	case "http":
		host := u.Hostname()
		if host == "localhost" {
			return true
		}
		ip := net.ParseIP(host)
		return ip != nil && ip.IsLoopback()
	default:
		return false
	}
}

// checkEnvAllowed refuses token configuration from environment variables
// that make the process read files or open connections on
// behalf of the (less privileged) invoking user in setuid/setgid processes.
func checkEnvAllowed(envVar string) error {
	if os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return serrors.New("token configuration from environment is not allowed "+
			"in setuid/setgid processes", "var", envVar)
	}
	return nil
}

// truncate shortens s to at most n bytes for use in error messages.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(truncated)"
}
