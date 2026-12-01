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
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/endhost"
	"github.com/scionproto/scion/pkg/private/xtest"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	endhostpb "github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/pkg/proto/endhost/v1/endhostconnect"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
	"github.com/scionproto/scion/private/storage"
	"github.com/scionproto/scion/private/trust"
)

func TestPathService(t *testing.T) {
	dir := genCrypto(t)
	trcS1 := xtest.LoadTRC(t, filepath.Join(dir, "trcs/ISD1-B1-S1.trc"))
	trcS2 := xtest.LoadTRC(t, filepath.Join(dir, "trcs/ISD1-B1-S2.trc"))
	chains := map[addr.IA][]*x509.Certificate{}
	for _, ia := range []addr.IA{ia110, ia111, ia112} {
		chains[ia] = xtest.LoadChain(t, filepath.Join(dir,
			"certs/ISD1-AS"+addr.FormatAS(ia.AS(), addr.WithFileSeparator())+".pem"))
	}
	signer := func(ia addr.IA) trust.Signer {
		return trust.Signer{
			PrivateKey: xtest.LoadSigner(t, filepath.Join(dir,
				"AS"+addr.FormatAS(ia.AS(), addr.WithFileSeparator())+"/crypto/as/cp-as.key")),
			Algorithm:    signed.ECDSAWithSHA256,
			IA:           ia,
			SubjectKeyID: chains[ia][0].SubjectKeyId,
			Expiration:   chains[ia][0].NotAfter,
			TRCID:        trcS2.TRC.ID,
		}
	}
	// Local AS is 1-ff00:0:111; up segment 110->111, down segment 110->112.
	topo := snet.Topology{
		LocalIA: ia111,
		Interface: func(id uint16) (netip.AddrPort, bool) {
			if id == ifID(ia110) {
				return netip.MustParseAddrPort("192.0.2.1:30001"), true
			}
			return netip.AddrPort{}, false
		},
	}
	up := newSegment(t, signer, ia110, ia111)
	down := newSegment(t, signer, ia110, ia112)

	type setup struct {
		trustHandler endhostconnect.TrustServiceHandler
		pages        []*endhostpb.ListSegmentsResponse
	}
	newService := func(t *testing.T, s setup) *endhost.PathService {
		mux := http.NewServeMux()
		mux.Handle(endhostconnect.NewSegmentsServiceHandler(&fakeSegmentsServer{pages: s.pages}))
		mux.Handle(endhostconnect.NewTrustServiceHandler(s.trustHandler))
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)

		db, err := storage.NewInMemoryTrustStorage()
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })
		_, err = db.InsertTRC(context.Background(), trcS1)
		require.NoError(t, err)

		ts := endhost.NewTrustService(server.URL, db, server.Client())
		ps := endhost.NewPathService(server.URL, topo, 1472, server.Client(), ts)
		t.Cleanup(func() { ps.Close() })
		return ps
	}
	trustServer := &fakeTrustServer{
		trcs:   []cppki.SignedTRC{trcS1, trcS2},
		chains: [][]*x509.Certificate{chains[ia110], chains[ia111], chains[ia112]},
	}
	page := func(up, down []*seg.PathSegment) *endhostpb.ListSegmentsResponse {
		return &endhostpb.ListSegmentsResponse{
			UpSegments:   toPB(up),
			DownSegments: toPB(down),
		}
	}
	ctx := context.Background()

	t.Run("verified paths, duplicates across pages removed", func(t *testing.T) {
		ps := newService(t, setup{
			trustHandler: trustServer,
			pages: []*endhostpb.ListSegmentsResponse{
				page([]*seg.PathSegment{up}, []*seg.PathSegment{down}),
				page([]*seg.PathSegment{up}, []*seg.PathSegment{down}),
			},
		})
		paths, err := ps.Paths(ctx, ia112)
		require.NoError(t, err)
		require.Len(t, paths, 1)
		assert.Equal(t, ia111, paths[0].Source())
		assert.Equal(t, ia112, paths[0].Destination())
		assert.Equal(t, "192.0.2.1:30001", paths[0].UnderlayNextHop().String())
	})

	t.Run("invalid segment filtered", func(t *testing.T) {
		tampered := newSegment(t, signer, ia110, ia112)
		tampered.ASEntries[1].Signed.Signature[10] ^= 0xff
		ps := newService(t, setup{
			trustHandler: trustServer,
			pages: []*endhostpb.ListSegmentsResponse{
				page([]*seg.PathSegment{up}, []*seg.PathSegment{tampered}),
			},
		})
		const verified = "endhost_api_segment_verification_segments_total"
		failed := counterValue(t, verified, "err_verify")
		ok := counterValue(t, verified, "ok_success")
		paths, err := ps.Paths(ctx, ia112)
		require.NoError(t, err)
		assert.Empty(t, paths)
		assert.Equal(t, failed+1, counterValue(t, verified, "err_verify"))
		assert.Equal(t, ok+1, counterValue(t, verified, "ok_success"))

		paths, err = ps.Paths(ctx, ia112, endhost.WithDisabledSegVerification())
		require.NoError(t, err)
		assert.Len(t, paths, 1)
	})

	t.Run("verification unsupported", func(t *testing.T) {
		ps := newService(t, setup{
			trustHandler: endhostconnect.UnimplementedTrustServiceHandler{},
			pages: []*endhostpb.ListSegmentsResponse{
				page([]*seg.PathSegment{up}, []*seg.PathSegment{down}),
			},
		})
		const pathsTotal = "endhost_api_paths_requests_total"
		const skippedTotal = "endhost_api_segment_verification_skipped_segments_total"

		// Required: fails before and after unsupported is known.
		for range 2 {
			unimplemented := counterValue(t, pathsTotal, "err_unimplemented")
			_, err := ps.Paths(ctx, ia112, endhost.WithRequiredSegVerification())
			assert.Error(t, err)
			assert.Equal(t, unimplemented+1, counterValue(t, pathsTotal, "err_unimplemented"))
		}

		// Default: unverified paths are returned.
		skipped := counterTotal(t, skippedTotal)
		paths, err := ps.Paths(ctx, ia112)
		require.NoError(t, err)
		assert.Len(t, paths, 1)
		assert.Equal(t, skipped+2, counterTotal(t, skippedTotal))
	})

	t.Run("verification unsupported, required after default request", func(t *testing.T) {
		ps := newService(t, setup{
			trustHandler: endhostconnect.UnimplementedTrustServiceHandler{},
			pages: []*endhostpb.ListSegmentsResponse{
				page([]*seg.PathSegment{up}, []*seg.PathSegment{down}),
			},
		})
		paths, err := ps.Paths(ctx, ia112)
		require.NoError(t, err)
		assert.Len(t, paths, 1)
		_, err = ps.Paths(ctx, ia112, endhost.WithRequiredSegVerification())
		assert.Error(t, err)
	})

	t.Run("local destination", func(t *testing.T) {
		ps := newService(t, setup{trustHandler: trustServer})
		paths, err := ps.Paths(ctx, ia111)
		require.NoError(t, err)
		require.Len(t, paths, 1)
		assert.Equal(t, snetpath.Empty{}, paths[0].Dataplane())
		assert.EqualValues(t, 1472, paths[0].Metadata().MTU)
	})

}

func toPB(segments []*seg.PathSegment) []*cppb.PathSegment {
	pbs := make([]*cppb.PathSegment, 0, len(segments))
	for _, s := range segments {
		pbs = append(pbs, seg.PathSegmentToPB(s))
	}
	return pbs
}

// fakeSegmentsServer returns the configured pages in order.
type fakeSegmentsServer struct {
	endhostconnect.UnimplementedSegmentsServiceHandler
	pages []*endhostpb.ListSegmentsResponse
}

func (s *fakeSegmentsServer) ListSegments(_ context.Context,
	req *connect.Request[endhostpb.ListSegmentsRequest]) (
	*connect.Response[endhostpb.ListSegmentsResponse], error) {

	idx := 0
	if req.Msg.PageToken != "" {
		var err error
		if idx, err = strconv.Atoi(req.Msg.PageToken); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	if idx >= len(s.pages) {
		return connect.NewResponse(&endhostpb.ListSegmentsResponse{}), nil
	}
	rep := &endhostpb.ListSegmentsResponse{
		UpSegments:   s.pages[idx].UpSegments,
		CoreSegments: s.pages[idx].CoreSegments,
		DownSegments: s.pages[idx].DownSegments,
	}
	if idx+1 < len(s.pages) {
		rep.NextPageToken = strconv.Itoa(idx + 1)
	}
	return connect.NewResponse(rep), nil
}
