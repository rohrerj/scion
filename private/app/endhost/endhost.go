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

// Package endhostapi connects SCION command line tools to the endhost API,
// which is the preferred way for applications to obtain the local topology
// and paths.
//
// Until the SCION daemon is retired, Connect falls back to the daemon (or
// the standalone daemon implementation using a local topology) if no endhost
// API is configured. This fallback is transitional and will be removed
// together with the daemon.
package endhost

import (
	"context"
	"os"
	"path/filepath"

	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/endhost"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/private/app/flag"
	"github.com/scionproto/scion/private/app/path"
)

// Conn is a connection to the endhost API or, as a transitional fallback, to
// the SCION daemon. Exactly one of Endhost and Daemon is set.
type Conn struct {
	// Topology is the topology of the local AS.
	Topology snet.Topology
	// Endhost is set if the endhost API is used.
	Endhost *endhost.Connector
	// Daemon is set if no endhost API is configured and the SCION daemon (or
	// the standalone daemon) is used instead. This fallback is transitional.
	Daemon daemon.Connector

	closers []func() error
}

// Connect connects to the endhost API configured in env (see
// env.EndhostApi()). If none is configured, it falls back to the SCION daemon
// as configured by env.Daemon() and env.ConfigDir().
//
// env.LoadExternalVars must have been called before. The returned Conn must
// be closed by the caller.
func Connect(ctx context.Context, env *flag.SCIONEnvironment) (*Conn, error) {
	if api := env.EndhostApi(); api != "" {
		return connectEndhost(ctx, api, env)
	}
	return connectDaemon(ctx, env)
}

func connectEndhost(
	ctx context.Context,
	api string,
	env *flag.SCIONEnvironment,
) (*Conn, error) {
	c := &Conn{}
	var opts []endhost.ConnectOption
	if dir := env.ConfigDir(); dir != "" {
		certsDir := filepath.Join(dir, "certs")
		if stat, err := os.Stat(certsDir); err == nil && stat.IsDir() {
			opts = append(opts, endhost.WithCertsDir(certsDir))
		}
	}
	tp, err := env.EndhostTokenProvider()
	if err != nil {
		return nil, serrors.Wrap("loading endhost API token", err)
	}
	if tp != nil {
		opts = append(opts, endhost.WithTokenProvider(tp))
		c.closers = append(c.closers, tp.Close)
	}
	conn, err := endhost.NewConnector(ctx, api, opts...)
	if err != nil {
		_ = c.Close()
		return nil, serrors.Wrap("connecting to endhost API", err, "api", api)
	}
	// The connector must be closed before the token provider it uses.
	c.closers = append([]func() error{conn.Close}, c.closers...)
	c.Endhost = conn
	c.Topology = conn.Topology
	return c, nil
}

func connectDaemon(ctx context.Context, env *flag.SCIONEnvironment) (*Conn, error) {
	sd, err := daemon.NewAutoConnector(ctx,
		daemon.WithDaemon(env.Daemon()),
		daemon.WithConfigDir(env.ConfigDir()),
	)
	if err != nil {
		return nil, serrors.Wrap("getting daemon connector", err)
	}
	topo, err := daemon.LoadTopology(ctx, sd)
	if err != nil {
		_ = sd.Close()
		return nil, serrors.Wrap("loading topology from daemon", err)
	}
	return &Conn{
		Topology: topo,
		Daemon:   sd,
		closers:  []func() error{sd.Close},
	}, nil
}

// PathOption returns the path.Option that makes path selection use this
// connection.
func (c *Conn) PathOption() path.Option {
	if c.Endhost != nil {
		return path.WithEndhostConnector(c.Endhost)
	}
	return path.WithDaemonConnector(c.Daemon)
}

// Close releases all resources held by the connection, including the token
// provider created by Connect.
func (c *Conn) Close() error {
	var errs serrors.List
	for _, closeFn := range c.closers {
		if err := closeFn(); err != nil {
			errs = append(errs, err)
		}
	}
	c.closers = nil
	return errs.ToError()
}
