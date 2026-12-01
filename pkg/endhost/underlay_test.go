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

package endhost_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/endhost"
	endhostpb "github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/pkg/proto/endhost/v1/endhostconnect"
	"github.com/scionproto/scion/pkg/snet"
)

type fakeUnderlayServer struct {
	endhostconnect.UnimplementedUnderlayServiceHandler
	rep *endhostpb.ListUnderlaysResponse
}

func (s fakeUnderlayServer) ListUnderlays(context.Context,
	*connect.Request[endhostpb.ListUnderlaysRequest]) (
	*connect.Response[endhostpb.ListUnderlaysResponse], error) {

	return connect.NewResponse(s.rep), nil
}

func startUnderlayServer(t *testing.T, rep *endhostpb.ListUnderlaysResponse) string {
	mux := http.NewServeMux()
	mux.Handle(endhostconnect.NewUnderlayServiceHandler(fakeUnderlayServer{rep: rep}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

// testUnderlays: 1-ff00:0:110 and 1-ff00:0:111 via UDP (111 without routers and
// only listed in local_ases), 1-ff00:0:112 only via SNAP, and 1-ff00:0:110 also
// via SNAP.
func testUnderlays() *endhostpb.ListUnderlaysResponse {
	return &endhostpb.ListUnderlaysResponse{
		Udp: &endhostpb.UdpUnderlay{
			LocalAses: []*endhostpb.LocalAs{
				{IsdAs: uint64(ia111), Mtu: 1400},
				{IsdAs: uint64(ia110), Mtu: 1472},
			},
			Routers: []*endhostpb.Router{
				{
					IsdAs:      uint64(ia110),
					Address:    "192.0.2.1:30001",
					Interfaces: []uint32{1, 2},
				},
				{
					IsdAs:       uint64(ia110),
					Address:     "[2001:db8::1]:30002",
					Interfaces:  []uint32{3},
					DirectPorts: &endhostpb.Router_PortRange{Start: 31000, End: 32000},
				},
			},
		},
		Snap: &endhostpb.SnapUnderlay{
			Snaps: []*endhostpb.Snap{{
				Address: "snap.example:443",
				IsdAses: []uint64{uint64(ia110), uint64(ia112)},
			}},
		},
	}
}

func TestListUnderlays(t *testing.T) {
	ctx := context.Background()
	t.Run("valid", func(t *testing.T) {
		us := endhost.NewUnderlayService(startUnderlayServer(t, testUnderlays()),
			http.DefaultClient)
		u, err := us.ListUnderlays(ctx, 0)
		require.NoError(t, err)

		assert.Equal(t, []endhost.LocalAS{{IA: ia111, MTU: 1400}, {IA: ia110, MTU: 1472}},
			u.Udp.LocalASes)
		assert.Equal(t, []addr.IA{ia111, ia110, ia112}, u.LocalIAs())
		mtu, ok := u.Udp.MTU(ia110)
		assert.True(t, ok)
		assert.EqualValues(t, 1472, mtu)

		require.Len(t, u.Udp.Routers, 2)
		assert.Equal(t, endhost.UdpRouter{
			IA:         ia110,
			Address:    netip.MustParseAddrPort("192.0.2.1:30001"),
			Interfaces: []uint16{1, 2},
			PortRange:  snet.TopologyPortRange{Start: 0, End: 65535},
		}, u.Udp.Routers[0])
		assert.Equal(t, snet.TopologyPortRange{Start: 31000, End: 32000},
			u.Udp.Routers[1].PortRange)
		assert.Equal(t, []endhost.Snap{{
			Address: "snap.example:443",
			IsdASes: []addr.IA{ia110, ia112},
		}}, u.Snap.Snaps)
	})

	type rep = endhostpb.ListUnderlaysResponse
	invalid := map[string]func(*rep){
		"MTU":          func(r *rep) { r.Udp.LocalAses[0].Mtu = 1 << 16 },
		"interface ID": func(r *rep) { r.Udp.Routers[0].Interfaces[0] = 1 << 16 },
		"port":         func(r *rep) { r.Udp.Routers[1].DirectPorts.End = 1 << 16 },
		"address":      func(r *rep) { r.Udp.Routers[0].Address = "router:30001" },
	}
	for name, mutate := range invalid {
		t.Run("invalid "+name, func(t *testing.T) {
			rep := testUnderlays()
			mutate(rep)
			us := endhost.NewUnderlayService(startUnderlayServer(t, rep), http.DefaultClient)
			_, err := us.ListUnderlays(ctx, 0)
			assert.Error(t, err)
		})
	}
}

func TestConnectorTopology(t *testing.T) {
	ctx := context.Background()
	connectTo := func(t *testing.T, opts ...endhost.ConnectOption) (*endhost.Connector, error) {
		url := startUnderlayServer(t, testUnderlays())
		opts = append(opts, endhost.WithInsecureConnection(),
			endhost.WithCertsDir(t.TempDir()))
		c, err := endhost.NewConnector(ctx, url, opts...)
		if c != nil {
			t.Cleanup(func() { c.Close() })
		}
		return c, err
	}

	t.Run("explicit local IA with routers", func(t *testing.T) {
		c, err := connectTo(t, endhost.WithLocalIA(ia110))
		require.NoError(t, err)
		topo := c.Topology
		assert.Equal(t, ia110, topo.LocalIA)
		// First router's (default) port range is used.
		assert.Equal(t, snet.TopologyPortRange{Start: 0, End: 65535}, topo.PortRange)
		a, ok := topo.Interface(2)
		assert.True(t, ok)
		assert.Equal(t, netip.MustParseAddrPort("192.0.2.1:30001"), a)
		a, ok = topo.Interface(3)
		assert.True(t, ok)
		assert.Equal(t, netip.MustParseAddrPort("[2001:db8::1]:30002"), a)
		_, ok = topo.Interface(4)
		assert.False(t, ok)

		// The MTU of the local AS is used for intra-AS paths.
		paths, err := c.PathService.Paths(ctx, ia110)
		require.NoError(t, err)
		require.Len(t, paths, 1)
		assert.EqualValues(t, 1472, paths[0].Metadata().MTU)
	})

	t.Run("default is first local AS", func(t *testing.T) {
		c, err := connectTo(t)
		require.NoError(t, err)
		assert.Equal(t, ia111, c.Topology.LocalIA)
		_, ok := c.Topology.Interface(1)
		assert.False(t, ok)
	})

	t.Run("selector", func(t *testing.T) {
		c, err := connectTo(t, endhost.WithLocalIASelector(func(*endhost.Underlays) addr.IA {
			return ia112
		}))
		require.NoError(t, err)
		assert.Equal(t, ia112, c.Topology.LocalIA)
	})

	t.Run("unknown local IA", func(t *testing.T) {
		_, err := connectTo(t, endhost.WithLocalIA(addr.MustParseIA("2-ff00:0:210")))
		assert.Error(t, err)
	})
}
