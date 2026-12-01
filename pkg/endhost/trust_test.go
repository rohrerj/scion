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
	"bytes"
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/endhost"
	"github.com/scionproto/scion/pkg/private/xtest"
	endhostpb "github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/pkg/proto/endhost/v1/endhostconnect"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/private/app/command"
	"github.com/scionproto/scion/private/storage"
	"github.com/scionproto/scion/private/trust"
	"github.com/scionproto/scion/scion-pki/testcrypto"
)

var (
	ia110 = addr.MustParseIA("1-ff00:0:110")
	ia111 = addr.MustParseIA("1-ff00:0:111")
	ia112 = addr.MustParseIA("1-ff00:0:112")
)

func TestTrustService(t *testing.T) {
	dir := genCrypto(t)
	trcS1 := xtest.LoadTRC(t, filepath.Join(dir, "trcs/ISD1-B1-S1.trc"))
	trcS2 := xtest.LoadTRC(t, filepath.Join(dir, "trcs/ISD1-B1-S2.trc"))
	chains := map[addr.IA][]*x509.Certificate{
		ia110: xtest.LoadChain(t, filepath.Join(dir, "certs/ISD1-ASff00_0_110.pem")),
		ia111: xtest.LoadChain(t, filepath.Join(dir, "certs/ISD1-ASff00_0_111.pem")),
		ia112: xtest.LoadChain(t, filepath.Join(dir, "certs/ISD1-ASff00_0_112.pem")),
	}
	signer := func(ia addr.IA) trust.Signer {
		chain := chains[ia]
		return trust.Signer{
			PrivateKey: xtest.LoadSigner(t, filepath.Join(dir,
				"AS"+addr.FormatAS(ia.AS(), addr.WithFileSeparator())+"/crypto/as/cp-as.key")),
			Algorithm:    signed.ECDSAWithSHA256,
			IA:           ia,
			SubjectKeyID: chain[0].SubjectKeyId,
			Expiration:   chain[0].NotAfter,
			TRCID:        trcS2.TRC.ID,
		}
	}
	newServer := func(t *testing.T) *fakeTrustServer {
		return &fakeTrustServer{
			trcs:   []cppki.SignedTRC{trcS1, trcS2},
			chains: [][]*x509.Certificate{chains[ia110], chains[ia111], chains[ia112]},
		}
	}
	newDB := func(t *testing.T, trcs ...cppki.SignedTRC) trust.DB {
		db, err := storage.NewInMemoryTrustStorage()
		require.NoError(t, err)
		t.Cleanup(func() { db.Close() })
		for _, trc := range trcs {
			_, err := db.InsertTRC(context.Background(), trc)
			require.NoError(t, err)
		}
		return db
	}
	ctx := context.Background()

	t.Run("verify segments with local base TRC", func(t *testing.T) {
		srv := newServer(t)
		db := newDB(t, trcS1)
		ts := endhost.NewTrustService(srv.start(t), db, http.DefaultClient,
			endhost.WithoutTRCBootstrap())

		segs := []*seg.PathSegment{
			newSegment(t, signer, ia110, ia111),
			newSegment(t, signer, ia110, ia112),
		}
		errs, err := ts.VerifyPathSegments(ctx, segs)
		require.NoError(t, err)
		require.Len(t, errs, len(segs))
		for _, err := range errs {
			assert.NoError(t, err)
		}
		// All three chains are fetched in one paginated request (page size 1).
		assert.EqualValues(t, 3, srv.listChainsCalls.Load())
		// TRC update S2 was fetched and verified against S1.
		latest, err := db.SignedTRC(ctx, cppki.TRCID{ISD: 1,
			Base: scrypto.LatestVer, Serial: scrypto.LatestVer})
		require.NoError(t, err)
		assert.Equal(t, trcS2.TRC.ID, latest.TRC.ID)

		// Second round is served from the DB / cache.
		errs, err = ts.VerifyPathSegments(ctx, segs)
		require.NoError(t, err)
		for _, err := range errs {
			assert.NoError(t, err)
		}
		assert.EqualValues(t, 3, srv.listChainsCalls.Load())
	})

	t.Run("bootstrap trust root", func(t *testing.T) {
		srv := newServer(t)
		ts := endhost.NewTrustService(srv.start(t), newDB(t), http.DefaultClient)
		errs, err := ts.VerifyPathSegments(ctx,
			[]*seg.PathSegment{newSegment(t, signer, ia110, ia111)})
		require.NoError(t, err)
		assert.NoError(t, errs[0])
	})

	t.Run("no trust root without bootstrap", func(t *testing.T) {
		srv := newServer(t)
		ts := endhost.NewTrustService(srv.start(t), newDB(t), http.DefaultClient,
			endhost.WithoutTRCBootstrap())
		errs, err := ts.VerifyPathSegments(ctx,
			[]*seg.PathSegment{newSegment(t, signer, ia110, ia111)})
		require.NoError(t, err)
		assert.Error(t, errs[0])
	})

	t.Run("tampered segment", func(t *testing.T) {
		srv := newServer(t)
		ts := endhost.NewTrustService(srv.start(t), newDB(t, trcS1), http.DefaultClient)
		good := newSegment(t, signer, ia110, ia111)
		bad := newSegment(t, signer, ia110, ia112)
		bad.ASEntries[1].Signed.Signature[10] ^= 0xff
		errs, err := ts.VerifyPathSegments(ctx, []*seg.PathSegment{good, bad})
		require.NoError(t, err)
		assert.NoError(t, errs[0])
		assert.Error(t, errs[1])
	})

	t.Run("AS entry signed by other AS", func(t *testing.T) {
		srv := newServer(t)
		ts := endhost.NewTrustService(srv.start(t), newDB(t, trcS1), http.DefaultClient)
		// The entry of 1-ff00:0:111 is signed with the key of 1-ff00:0:112.
		s := newSegment(t, func(ia addr.IA) trust.Signer {
			if ia == ia111 {
				return signer(ia112)
			}
			return signer(ia)
		}, ia110, ia111)
		errs, err := ts.VerifyPathSegments(ctx, []*seg.PathSegment{s})
		require.NoError(t, err)
		assert.Error(t, errs[0])
	})

	t.Run("chain not verifiable against TRC", func(t *testing.T) {
		otherDir := genCrypto(t)
		otherTRC := xtest.LoadTRC(t, filepath.Join(otherDir, "trcs/ISD1-B1-S1.trc"))
		srv := newServer(t)
		// Locally we trust a different ISD 1 root than the one that issued the chains.
		ts := endhost.NewTrustService(srv.start(t), newDB(t, otherTRC), http.DefaultClient)
		errs, err := ts.VerifyPathSegments(ctx,
			[]*seg.PathSegment{newSegment(t, signer, ia110, ia111)})
		require.NoError(t, err)
		assert.Error(t, errs[0])
	})

	t.Run("unimplemented", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.Handle(endhostconnect.NewTrustServiceHandler(
			endhostconnect.UnimplementedTrustServiceHandler{}))
		server := httptest.NewServer(mux)
		t.Cleanup(server.Close)
		ts := endhost.NewTrustService(server.URL, newDB(t, trcS1), server.Client())
		_, err := ts.VerifyPathSegments(ctx,
			[]*seg.PathSegment{newSegment(t, signer, ia110, ia111)})
		assert.Equal(t, connect.CodeUnimplemented, connect.CodeOf(err))
	})

	t.Run("GetTRC and GetChains", func(t *testing.T) {
		srv := newServer(t)
		ts := endhost.NewTrustService(srv.start(t), newDB(t), http.DefaultClient)

		trc, err := ts.GetTRC(ctx, cppki.TRCID{ISD: 1,
			Base: scrypto.LatestVer, Serial: scrypto.LatestVer})
		require.NoError(t, err)
		assert.Equal(t, trcS2.TRC.ID, trc.TRC.ID)

		trc, err = ts.GetTRC(ctx, trcS1.TRC.ID)
		require.NoError(t, err)
		assert.Equal(t, trcS1.Raw, trc.Raw)

		got, err := ts.GetChains(ctx, trust.ChainQuery{
			IA:           ia111,
			SubjectKeyID: chains[ia111][0].SubjectKeyId,
		})
		require.NoError(t, err)
		require.Len(t, got, 1)
		assert.Equal(t, chains[ia111][0].Raw, got[0][0].Raw)
	})
}

// newSegment creates a segment originated by ases[0] traversing all ases, where
// each AS entry is signed by signer(<entry IA>). The interface ID towards a
// neighbor is ifID(neighbor).
func newSegment(t *testing.T, signer func(addr.IA) trust.Signer,
	ases ...addr.IA) *seg.PathSegment {

	t.Helper()
	ps, err := seg.CreateSegment(time.Now(), 1)
	require.NoError(t, err)
	for i, ia := range ases {
		var prev, next addr.IA
		if i > 0 {
			prev = ases[i-1]
		}
		if i+1 < len(ases) {
			next = ases[i+1]
		}
		entry := seg.ASEntry{
			Local: ia,
			Next:  next,
			MTU:   1500,
			HopEntry: seg.HopEntry{
				HopField: seg.HopField{
					ConsIngress: ifID(prev),
					ConsEgress:  ifID(next),
					ExpTime:     63,
				},
				IngressMTU: 1500,
			},
		}
		require.NoError(t, ps.AddASEntry(context.Background(), entry, signer(ia)))
	}
	return ps
}

// ifID returns the interface ID used towards neighbor (0 for no neighbor).
func ifID(neighbor addr.IA) uint16 {
	return uint16(neighbor.AS() & 0xfff)
}

// fakeTrustServer serves trust material with a page size of one chain.
type fakeTrustServer struct {
	endhostconnect.UnimplementedTrustServiceHandler
	trcs            []cppki.SignedTRC
	chains          [][]*x509.Certificate
	listChainsCalls atomic.Int32
}

func (s *fakeTrustServer) start(t *testing.T) string {
	mux := http.NewServeMux()
	mux.Handle(endhostconnect.NewTrustServiceHandler(s))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server.URL
}

func (s *fakeTrustServer) GetTrc(_ context.Context,
	req *connect.Request[endhostpb.GetTrcRequest]) (
	*connect.Response[endhostpb.GetTrcResponse], error) {

	var found *cppki.SignedTRC
	for i, trc := range s.trcs {
		id := trc.TRC.ID
		if uint32(id.ISD) != req.Msg.Isd {
			continue
		}
		if (req.Msg.Base == 0 && req.Msg.Serial == 0) ||
			(uint64(id.Base) == req.Msg.Base && uint64(id.Serial) == req.Msg.Serial) {
			found = &s.trcs[i]
		}
	}
	if found == nil {
		return nil, connect.NewError(connect.CodeNotFound, nil)
	}
	return connect.NewResponse(&endhostpb.GetTrcResponse{Trc: found.Raw}), nil
}

func (s *fakeTrustServer) ListChains(_ context.Context,
	req *connect.Request[endhostpb.ListChainsRequest]) (
	*connect.Response[endhostpb.ListChainsResponse], error) {

	s.listChainsCalls.Add(1)
	var matching []*endhostpb.Chain
	for _, subject := range req.Msg.Subjects {
		for _, chain := range s.chains {
			ia, err := cppki.ExtractIA(chain[0].Subject)
			if err != nil {
				return nil, err
			}
			if uint64(ia) == subject.IsdAs &&
				bytes.Equal(chain[0].SubjectKeyId, subject.SubjectKeyId) {
				matching = append(matching, &endhostpb.Chain{
					Subject: subject,
					AsCert:  chain[0].Raw,
					CaCert:  chain[1].Raw,
				})
			}
		}
	}
	offset := 0
	if req.Msg.PageToken != "" {
		var err error
		if offset, err = strconv.Atoi(req.Msg.PageToken); err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err)
		}
	}
	rep := &endhostpb.ListChainsResponse{}
	if offset < len(matching) {
		rep.Chains = matching[offset : offset+1]
	}
	if offset+1 < len(matching) {
		rep.NextPageToken = strconv.Itoa(offset + 1)
	}
	return connect.NewResponse(rep), nil
}

func genCrypto(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var buf bytes.Buffer
	cmd := testcrypto.Cmd(command.StringPather(""))
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)
	cmd.SetArgs([]string{
		"-t", "testdata/trust.topo",
		"-o", dir,
		"--as-validity", "1y",
	})
	require.NoError(t, cmd.Execute(), buf.String())
	cmd.SetArgs([]string{"update", "-o", dir})
	require.NoError(t, cmd.Execute(), buf.String())
	return dir
}
