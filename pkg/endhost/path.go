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
	"fmt"
	"net"
	"net/http"
	"slices"
	"sort"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/ctrl/path_mgmt"
	"github.com/scionproto/scion/pkg/private/prom"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/pkg/proto/endhost/v1/endhostconnect"
	seg "github.com/scionproto/scion/pkg/segment"
	rawpath "github.com/scionproto/scion/pkg/slayers/path"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
	"github.com/scionproto/scion/private/path/combinator"
	"github.com/scionproto/scion/private/periodic"
	"github.com/scionproto/scion/private/revcache"
	"github.com/scionproto/scion/private/revcache/memrevcache"
)

const (
	// segmentsPageSize is the number of segments requested per ListSegments page
	// (the maximum the server accepts).
	segmentsPageSize = 64
	// defaultNumPaths is the number of paths Paths aims for if WithNumberOfPaths
	// is not set.
	defaultNumPaths = 64
)

// errVerificationUnsupported is returned if segment verification is required (see
// WithRequiredSegVerification) but the endhost API does not implement the trust
// service.
var errVerificationUnsupported = serrors.New(
	"segment verification requested but unsupported by endhost API")

// PathService resolves end-to-end paths from the local IA by combining path
// segments obtained from the endhost API.
type PathService struct {
	client       endhostconnect.SegmentsServiceClient
	trustService *TrustService
	topo         snet.Topology
	localMTU     uint16
	revCache     revcache.RevCache
	revCleaner   *periodic.Runner
	// verificationUnsupported caches that the endhost API does not implement
	// the trust service, so that it is not probed on every request.
	verificationUnsupported atomic.Bool

	// EndhostRevocationHandler stores revocations (e.g., from SCMP messages) so that
	// paths over revoked interfaces are filtered out.
	EndhostRevocationHandler snet.RevocationHandler
}

// NewPathService creates a path service for the local IA of topo. localMTU is the
// AS-internal MTU of the local AS (0 if unknown); it is used for intra-AS paths.
func NewPathService(url string, topo snet.Topology, localMTU uint16, httpClient *http.Client,
	trustService *TrustService) *PathService {

	revCache := memrevcache.New()
	cleaner := revcache.NewCleaner(revCache, "endhost_revocation")
	return &PathService{
		client:                   endhostconnect.NewSegmentsServiceClient(httpClient, url),
		trustService:             trustService,
		topo:                     topo,
		localMTU:                 localMTU,
		revCache:                 revCache,
		revCleaner:               periodic.Start(cleaner, 10*time.Second, 10*time.Second),
		EndhostRevocationHandler: revocationHandler{revCache: revCache},
	}
}

// Close stops the revocation cleaner and closes the revocation cache.
func (s *PathService) Close() error {
	if s.revCleaner != nil {
		s.revCleaner.Stop()
	}
	if s.revCache != nil {
		return s.revCache.Close()
	}
	return nil
}

type revocationHandler struct {
	revCache revcache.RevCache
}

func (h revocationHandler) Revoke(ctx context.Context, revInfo *path_mgmt.RevInfo) error {
	_, err := h.revCache.Insert(ctx, revInfo)
	return err
}

type PathReqOption func(*pathReqOptions)
type pathReqOptions struct {
	disableVerifyPathSegments  bool
	numPaths                   uint32
	requireSegmentVerification bool
}

// WithDisabledSegVerification disables the verification of path segments.
func WithDisabledSegVerification() PathReqOption {
	return func(o *pathReqOptions) {
		o.disableVerifyPathSegments = true
	}
}

// WithNumberOfPaths sets the maximum number of paths to return.
// If the limit is not reached after requesting a page, further
// pages are requested.
func WithNumberOfPaths(n uint32) PathReqOption {
	return func(o *pathReqOptions) {
		o.numPaths = n
	}
}

// WithRequiredSegVerification makes path lookups fail if the endhost API does not
// implement the trust service and path segments therefore cannot be verified. By
// default, unverified paths are returned in that case.
//
// TODO: make this the default once all ASes that support the endhost API also
// support the trust endpoints.
func WithRequiredSegVerification() PathReqOption {
	return func(o *pathReqOptions) {
		o.requireSegmentVerification = true
	}
}

// Query implements snet.PathQuerier. It calls Paths without options.
func (s *PathService) Query(ctx context.Context, dst addr.IA) ([]snet.Path, error) {
	return s.Paths(ctx, dst)
}

// Paths returns paths from the local IA to the destination IA.
// It asks for the corresponding path segments from the endhost API endpoint and combines them
// into end to end paths. Unless disabled with WithDisabledSegVerification, path segments that
// fail verification are filtered out. If the endhost API does not implement the trust service,
// the segments are used unverified, unless WithRequiredSegVerification is set, in which case an
// error is returned. The maximum number of paths returned can be configured via
// WithNumberOfPaths.
func (s *PathService) Paths(ctx context.Context, dst addr.IA, opts ...PathReqOption) (
	_ []snet.Path, err error) {

	defer func() { incResult(metricPathsTotal, resultFromErr(err)) }()
	options := &pathReqOptions{}
	for _, opt := range opts {
		opt(options)
	}
	if dst == s.topo.LocalIA {
		return []snet.Path{intraASPath(dst, s.localMTU)}, nil
	}
	maxPaths := defaultNumPaths
	if options.numPaths != 0 {
		maxPaths = int(options.numPaths)
	}

	logger := log.FromCtx(ctx)
	pager := s.newPaginator(dst)
	paths := make([]snet.Path, 0, maxPaths)
	seen := make(map[snet.PathFingerprint]struct{})
	for len(paths) < maxPaths && pager.hasNext {
		var up, core, down []*seg.PathSegment
		up, core, down, err = pager.next(ctx)
		if err != nil {
			return nil, err
		}
		if !options.disableVerifyPathSegments {
			up, core, down, err = s.verifySegments(ctx, up, core, down,
				options.requireSegmentVerification)
			if err != nil {
				return nil, err
			}
		}
		combined := combinator.Combine(s.topo.LocalIA, dst, up, core, down, false)
		for _, p := range s.filterRevoked(ctx, combined) {
			if _, ok := seen[p.Fingerprint]; ok {
				continue
			}
			seen[p.Fingerprint] = struct{}{}
			nextHop, ok := s.nextHop(p)
			if !ok {
				logger.Debug("Skipping path with unknown first hop interface",
					"dst", dst, "interfaces", p.Metadata.Interfaces)
				continue
			}
			paths = append(paths, snetpath.Path{
				Src:           s.topo.LocalIA,
				Dst:           dst,
				DataplanePath: p.SCIONPath,
				Meta:          p.Metadata,
				NextHop:       nextHop,
			})
		}
	}
	if len(paths) > maxPaths {
		paths = paths[:maxPaths]
	}
	return paths, nil
}

// intraASPath returns the empty path used to reach hosts in the local AS.
func intraASPath(ia addr.IA, mtu uint16) snet.Path {
	return snetpath.Path{
		Src:           ia,
		Dst:           ia,
		DataplanePath: snetpath.Empty{},
		Meta: snet.PathMetadata{
			MTU:    mtu,
			Expiry: time.Now().Add(rawpath.MaxTTL),
		},
	}
}

// nextHop returns the underlay address of the router owning the first interface of p.
func (s *PathService) nextHop(p combinator.Path) (*net.UDPAddr, bool) {
	if len(p.Metadata.Interfaces) == 0 {
		return nil, false
	}
	addrPort, ok := s.topo.Interface(uint16(p.Metadata.Interfaces[0].ID))
	if !ok {
		return nil, false
	}
	return net.UDPAddrFromAddrPort(addrPort), true
}

// verifySegments verifies all segments in a single call to the trust service and
// returns only the valid ones. If the endhost API does not implement the trust
// service, errVerificationUnsupported is returned if required is set, and the
// unverified segments otherwise.
func (s *PathService) verifySegments(ctx context.Context,
	up, core, down []*seg.PathSegment, required bool) (
	[]*seg.PathSegment, []*seg.PathSegment, []*seg.PathSegment, error) {

	unsupported := func() ([]*seg.PathSegment, []*seg.PathSegment, []*seg.PathSegment, error) {
		if required {
			return nil, nil, nil, errVerificationUnsupported
		}
		metricUnverifiedSegments.Add(float64(len(up) + len(core) + len(down)))
		return up, core, down, nil
	}
	if s.verificationUnsupported.Load() {
		return unsupported()
	}
	if s.trustService == nil {
		return nil, nil, nil, serrors.New("trust service not configured")
	}
	all := slices.Concat(up, core, down)
	if len(all) == 0 {
		return up, core, down, nil
	}
	verificationErrors, err := s.trustService.VerifyPathSegments(ctx, all)
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		if !s.verificationUnsupported.Swap(true) {
			log.FromCtx(ctx).Debug("Endhost API does not support segment verification, " +
				"using unverified path segments unless verification is required")
		}
		return unsupported()
	}
	if err != nil {
		return nil, nil, nil, serrors.Wrap("verifying path segments", err)
	}

	logger := log.FromCtx(ctx)
	offset := 0
	keepValid := func(segments []*seg.PathSegment) []*seg.PathSegment {
		valid := make([]*seg.PathSegment, 0, len(segments))
		for i, segment := range segments {
			if err := verificationErrors[offset+i]; err != nil {
				logger.Debug("Path segment filtered", "first_ia", segment.FirstIA(),
					"last_ia", segment.LastIA(), "err", err)
				continue
			}
			valid = append(valid, segment)
		}
		offset += len(segments)
		return valid
	}
	// The order must match the order of the segments passed to VerifyPathSegments.
	up = keepValid(up)
	core = keepValid(core)
	down = keepValid(down)
	return up, core, down, nil
}

func (s *PathService) filterRevoked(ctx context.Context,
	paths []combinator.Path) []combinator.Path {

	logger := log.FromCtx(ctx)
	var newPaths []combinator.Path
	debugOn := logger.Enabled(log.DebugLevel)
	revokedInterfaces := make(map[snet.PathInterface]struct{})
	for _, path := range paths {
		revoked := false
		for _, iface := range path.Metadata.Interfaces {
			// cache automatically expires outdated revocations every second,
			// so a cache hit implies revocation is still active.
			rev, err := s.revCache.Get(ctx, revcache.NewKey(iface.IA, iface.ID))
			if err != nil {
				logger.Error("Failed to get revocation", "err", err)
				// continue, the client might still get some usable paths like this.
			}
			if rev != nil && debugOn {
				revokedInterfaces[snet.PathInterface{IA: iface.IA, ID: iface.ID}] = struct{}{}
			}
			revoked = revoked || rev != nil
		}
		if !revoked {
			newPaths = append(newPaths, path)
		}
	}
	if len(paths) != len(newPaths) {
		logger.Debug("Filtered paths with revocations",
			"num_paths", len(paths), "num_revoked_paths", len(paths)-len(newPaths),
			"revoked_due_to", revocationsString(revokedInterfaces))
	}
	return newPaths
}

func revocationsString(revocations map[snet.PathInterface]struct{}) string {
	r := make([]string, 0, len(revocations))
	for i := range revocations {
		r = append(r, i.String())
	}
	sort.Strings(r)
	return fmt.Sprint(r)
}

// paginator iterates over the pages of a ListSegments request. The server
// aligns pages with paths, i.e., each page contains all segments needed to
// combine the paths it covers.
type paginator struct {
	client    endhostconnect.SegmentsServiceClient
	src, dst  addr.IA
	pageToken string
	hasNext   bool
}

func (s *PathService) newPaginator(dst addr.IA) *paginator {
	return &paginator{
		client:  s.client,
		src:     s.topo.LocalIA,
		dst:     dst,
		hasNext: true,
	}
}

func (p *paginator) next(ctx context.Context) (
	_, _, _ []*seg.PathSegment, err error) {

	defer func() { metricListSegmentsTotal.Increment(err, prom.LabelDst, p.dst.String()) }()
	res, err := p.client.ListSegments(ctx, connect.NewRequest(&endhost.ListSegmentsRequest{
		SrcIsdAs:  uint64(p.src),
		DstIsdAs:  uint64(p.dst),
		PageSize:  segmentsPageSize,
		PageToken: p.pageToken,
	}))
	if err != nil {
		return nil, nil, nil, serrors.Wrap("on ListSegments", err)
	}
	p.pageToken = res.Msg.NextPageToken
	p.hasNext = p.pageToken != ""

	up, err := segmentsFromPB(res.Msg.UpSegments)
	if err != nil {
		return nil, nil, nil, serrors.Wrap("parsing up segments", err)
	}
	core, err := segmentsFromPB(res.Msg.CoreSegments)
	if err != nil {
		return nil, nil, nil, serrors.Wrap("parsing core segments", err)
	}
	down, err := segmentsFromPB(res.Msg.DownSegments)
	if err != nil {
		return nil, nil, nil, serrors.Wrap("parsing down segments", err)
	}
	return up, core, down, nil
}

func segmentsFromPB(pbs []*cppb.PathSegment) ([]*seg.PathSegment, error) {
	segments := make([]*seg.PathSegment, 0, len(pbs))
	for _, pb := range pbs {
		ps, err := seg.SegmentFromPB(pb)
		if err != nil {
			return nil, serrors.Join(errParse, err)
		}
		segments = append(segments, ps)
	}
	return segments, nil
}
