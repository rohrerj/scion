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
	"crypto/x509"
	"net"
	"net/http"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/patrickmn/go-cache"
	"google.golang.org/protobuf/proto"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	cppb "github.com/scionproto/scion/pkg/proto/control_plane"
	"github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/pkg/proto/endhost/v1/endhostconnect"
	"github.com/scionproto/scion/pkg/scrypto"
	"github.com/scionproto/scion/pkg/scrypto/cppki"
	"github.com/scionproto/scion/pkg/scrypto/signed"
	seg "github.com/scionproto/scion/pkg/segment"
	"github.com/scionproto/scion/private/segment/segverifier"
	"github.com/scionproto/scion/private/trust"
	"github.com/scionproto/scion/private/trust/compat"
	trustgrpc "github.com/scionproto/scion/private/trust/grpc"
)

// TrustService gives an endhost access to the SCION control-plane PKI through the endhost API.
//
// All trust material is verified before it is used or stored:
//   - TRC updates are verified against their predecessor TRC.
//   - Certificate chains are verified against the active TRC(s) of their ISD.
//   - Path segments are verified AS entry by AS entry, binding each signature to the
//     ISD-AS and validity period of the entry.
//
// The heavy lifting is done by the generic trust machinery in private/trust; this
// type only plugs the endhost API in as the source of trust material.
//
// Trust roots: if no TRC for an ISD is available locally (e.g., loaded from the certs
// directory), the base TRC of that ISD is fetched from the endhost API and trusted on
// first use, unless this was disabled with WithoutTRCBootstrap.
type TrustService struct {
	db       trust.DB
	fetcher  apiFetcher
	roots    *trustRoots
	engine   trust.Provider
	verifier compat.Verifier
}

// TrustServiceOption configures a TrustService.
type TrustServiceOption func(*TrustService)

// WithoutTRCBootstrap disables trust-on-first-use of base TRCs fetched from the endhost
// API. Only TRCs already present in the trust DB, and updates verifiable against them,
// are trusted.
func WithoutTRCBootstrap() TrustServiceOption {
	return func(t *TrustService) {
		t.roots.bootstrap = false
	}
}

// NewTrustService creates a trust service that fetches missing trust material from
// the endhost API at url and stores verified material in db.
func NewTrustService(url string, db trust.DB, httpClient *http.Client,
	opts ...TrustServiceOption) *TrustService {

	fetcher := apiFetcher{client: endhostconnect.NewTrustServiceClient(httpClient, url)}
	t := &TrustService{
		db:      db,
		fetcher: fetcher,
		roots:   &trustRoots{db: db, fetcher: fetcher, bootstrap: true},
	}
	for _, opt := range opts {
		opt(t)
	}
	t.engine = engine{
		FetchingProvider: trust.FetchingProvider{
			DB:       db,
			Fetcher:  fetcher,
			Recurser: trust.LocalOnlyRecurser{},
			Router:   apiRouter{},
		},
		roots: t.roots,
	}
	t.verifier = compat.Verifier{Verifier: trust.Verifier{
		Engine: t.engine,
		Cache:  cache.New(time.Minute, time.Minute),
	}}
	return t
}

// GetTRC returns the TRC with the given ID. If both base and serial are
// scrypto.LatestVer, the latest TRC known to the endhost API is resolved.
// Missing TRCs are fetched from the endhost API and verified against their
// predecessor before they are stored and returned.
func (t *TrustService) GetTRC(ctx context.Context, id cppki.TRCID) (cppki.SignedTRC, error) {
	latest := id.Base.IsLatest() && id.Serial.IsLatest()
	if !latest {
		if err := id.Validate(); err != nil {
			return cppki.SignedTRC{}, err
		}
	}
	if err := t.roots.ensure(ctx, id.ISD); err != nil {
		return cppki.SignedTRC{}, err
	}
	if latest {
		remote, err := t.fetcher.TRC(ctx, id, nil)
		if err != nil {
			return cppki.SignedTRC{}, err
		}
		id = remote.TRC.ID
	}
	// Resolves and verifies all updates between the latest local TRC and id.
	if err := t.engine.NotifyTRC(ctx, id); err != nil {
		return cppki.SignedTRC{}, err
	}
	trc, err := t.db.SignedTRC(ctx, id)
	if err != nil {
		return cppki.SignedTRC{}, err
	}
	if trc.IsZero() {
		return cppki.SignedTRC{}, serrors.New("TRC not found", "id", id)
	}
	return trc, nil
}

// GetChains returns the certificate chains matching the query that are verifiable
// against the currently active TRC(s) of the subject's ISD. Missing chains are
// fetched from the endhost API.
func (t *TrustService) GetChains(ctx context.Context,
	query trust.ChainQuery) ([][]*x509.Certificate, error) {

	if err := t.roots.ensure(ctx, query.IA.ISD()); err != nil {
		return nil, err
	}
	return t.engine.GetChains(ctx, query)
}

// VerifyPathSegments verifies the provided path segments. All certificate chains
// that are not yet available locally are fetched in a single (paginated) ListChains
// request before verification.
//
// The returned slice has the same length as segments; entry i is nil if segment i
// is valid and contains the verification error otherwise. The second return value
// is only non-nil if verification could not be attempted at all, e.g., because the
// endhost API does not implement the trust service.
func (t *TrustService) VerifyPathSegments(ctx context.Context,
	segments []*seg.PathSegment) ([]error, error) {

	ctx, err := t.prefetchChains(ctx, segments)
	if err != nil {
		addResult(metricSegmentVerification, len(segments), resultFromErr(err))
		return nil, err
	}
	verificationErrors := make([]error, len(segments))
	for i, segment := range segments {
		verificationErrors[i] = segverifier.VerifySegment(ctx, t.verifier, nil, segment)
		incResult(metricSegmentVerification, segmentResult(verificationErrors[i]))
	}
	return verificationErrors, nil
}

// prefetchChains fetches the chains of all AS entry signers that are not yet in the
// trust DB with one ListChains request and attaches them to the returned context.
// The fetcher serves them from there when the verifier asks for them, so they still
// go through the regular verification in trust.FetchingProvider.
func (t *TrustService) prefetchChains(ctx context.Context,
	segments []*seg.PathSegment) (context.Context, error) {

	seen := make(map[subjectKey]struct{})
	var missing []subjectKey
	for _, segment := range segments {
		for _, asEntry := range segment.ASEntries {
			key, err := signerOf(asEntry)
			if err != nil {
				// Malformed entries are reported by the verifier for the affected segment.
				continue
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			local, err := t.db.Chains(ctx, trust.ChainQuery{
				IA:           key.ia,
				SubjectKeyID: []byte(key.subjectKeyID),
			})
			if err != nil {
				return nil, serrors.Wrap("looking up chains in trust DB",
					serrors.Join(errDB, err))
			}
			if len(local) == 0 {
				missing = append(missing, key)
			}
		}
	}
	if len(missing) == 0 {
		return ctx, nil
	}
	// Request chains irrespective of validity: the subject key ID already narrows the
	// result down to a few chains, and the verifier filters by the AS entry validity.
	chains, err := t.fetcher.listChains(ctx, missing, cppki.Validity{})
	if err != nil {
		return nil, err
	}
	return context.WithValue(ctx, prefetchedChainsKey{}, chains), nil
}

// signerOf extracts the (unverified) signer of an AS entry.
func signerOf(asEntry seg.ASEntry) (subjectKey, error) {
	hdr, err := signed.ExtractUnverifiedHeader(asEntry.Signed)
	if err != nil {
		return subjectKey{}, err
	}
	var keyID cppb.VerificationKeyID
	if err := proto.Unmarshal(hdr.VerificationKeyID, &keyID); err != nil {
		return subjectKey{}, err
	}
	ia := addr.IA(keyID.IsdAs)
	if len(keyID.SubjectKeyId) == 0 || ia.IsWildcard() {
		return subjectKey{}, serrors.New("invalid verification key ID")
	}
	return subjectKey{ia: ia, subjectKeyID: string(keyID.SubjectKeyId)}, nil
}

// engine is the trust.Provider used by the verifier. It makes sure a trust root for
// the ISD exists before TRC updates are resolved by the FetchingProvider.
type engine struct {
	trust.FetchingProvider
	roots *trustRoots
}

func (e engine) NotifyTRC(ctx context.Context, id cppki.TRCID, opts ...trust.Option) error {
	if err := e.roots.ensure(ctx, id.ISD); err != nil {
		return err
	}
	return e.FetchingProvider.NotifyTRC(ctx, id, opts...)
}

// trustRoots makes sure that the trust DB contains a TRC for an ISD.
type trustRoots struct {
	db        trust.DB
	fetcher   apiFetcher
	bootstrap bool
	mu        sync.Mutex
}

// ensure checks that a TRC for isd is in the trust DB. If none is and bootstrapping
// is enabled, the base TRC of the latest TRC known to the endhost API is fetched,
// checked for self-consistency and inserted (trust on first use). Updates on top of
// that base are resolved and verified later through the FetchingProvider.
func (r *trustRoots) ensure(ctx context.Context, isd addr.ISD) error {
	if isd == 0 {
		return cppki.ErrWildcardISD
	}
	latestID := cppki.TRCID{ISD: isd, Base: scrypto.LatestVer, Serial: scrypto.LatestVer}

	r.mu.Lock()
	defer r.mu.Unlock()

	local, err := r.db.SignedTRC(ctx, latestID)
	if err != nil {
		return serrors.Wrap("looking up TRC in trust DB", serrors.Join(errDB, err), "isd", isd)
	}
	if !local.IsZero() {
		return nil
	}
	if !r.bootstrap {
		return serrors.New("no TRC for ISD available locally", "isd", isd)
	}
	return r.bootstrapISD(ctx, isd)
}

// bootstrapISD fetches, checks and inserts the base TRC of the latest TRC of isd.
// The caller must hold r.mu.
func (r *trustRoots) bootstrapISD(ctx context.Context, isd addr.ISD) (err error) {
	defer func() { incResult(metricTRCBootstrap, resultFromErr(err)) }()
	latestID := cppki.TRCID{ISD: isd, Base: scrypto.LatestVer, Serial: scrypto.LatestVer}
	latest, err := r.fetcher.TRC(ctx, latestID, nil)
	if err != nil {
		return serrors.Wrap("fetching latest TRC", err, "isd", isd)
	}
	base := latest
	if !latest.TRC.ID.IsBase() {
		baseID := cppki.TRCID{ISD: isd, Base: latest.TRC.ID.Base, Serial: latest.TRC.ID.Base}
		if base, err = r.fetcher.TRC(ctx, baseID, nil); err != nil {
			return serrors.Wrap("fetching base TRC", err, "id", baseID)
		}
	}
	if err := base.Verify(nil); err != nil {
		return serrors.Wrap("verifying base TRC", serrors.Join(errVerify, err),
			"id", base.TRC.ID)
	}
	if _, err := r.db.InsertTRC(ctx, base); err != nil {
		return serrors.Wrap("inserting base TRC", serrors.Join(errDB, err), "id", base.TRC.ID)
	}
	log.FromCtx(ctx).Info("Bootstrapped trust root from endhost API (trust on first use)",
		"id", base.TRC.ID)
	return nil
}

// apiRouter satisfies trust.Router. All trust material is fetched from the
// endhost API, so there is no server to choose.
type apiRouter struct{}

func (apiRouter) ChooseServer(context.Context, addr.ISD) (net.Addr, error) {
	return nil, nil
}

// subjectKey identifies a certificate chain by its subject. The subject key ID is
// stored as string so that the type can be used as map key.
type subjectKey struct {
	ia           addr.IA
	subjectKeyID string
}

// prefetchedChainsKey is the context key under which prefetched chains
// (map[subjectKey][][]*x509.Certificate) are passed to the apiFetcher.
type prefetchedChainsKey struct{}

// apiFetcher implements trust.Fetcher on top of the endhost API trust service.
// The server argument of the trust.Fetcher methods is ignored. Fetched material is
// only checked for well-formedness here; verification against TRCs is done by the
// caller (trust.FetchingProvider).
type apiFetcher struct {
	client endhostconnect.TrustServiceClient
}

// Chains returns the chains matching the query, either from the chains prefetched
// into ctx or by issuing a ListChains request.
func (f apiFetcher) Chains(ctx context.Context, query trust.ChainQuery,
	_ net.Addr) ([][]*x509.Certificate, error) {

	key := subjectKey{ia: query.IA, subjectKeyID: string(query.SubjectKeyID)}
	if prefetched, ok := ctx.Value(prefetchedChainsKey{}).(map[subjectKey][][]*x509.Certificate); ok {
		if chains, ok := prefetched[key]; ok {
			return filterValidity(chains, query.Validity), nil
		}
	}
	fetched, err := f.listChains(ctx, []subjectKey{key}, query.Validity)
	if err != nil {
		return nil, err
	}
	chains := fetched[key]
	if err := trustgrpc.CheckChainsMatchQuery(query, chains); err != nil {
		return nil, serrors.Wrap("chains do not match query", err)
	}
	return chains, nil
}

// TRC fetches the TRC with the given ID. If both base and serial are
// scrypto.LatestVer, the latest TRC of the ISD is fetched.
func (f apiFetcher) TRC(ctx context.Context, id cppki.TRCID,
	_ net.Addr) (_ cppki.SignedTRC, err error) {

	defer func() { metricGetTRCTotal.Increment(err) }()
	rep, err := f.client.GetTrc(ctx, connect.NewRequest(&endhost.GetTrcRequest{
		Isd:    uint32(id.ISD),
		Base:   uint64(id.Base),
		Serial: uint64(id.Serial),
	}))
	if err != nil {
		return cppki.SignedTRC{}, serrors.Wrap("on GetTrc", err, "id", id)
	}
	trc, err := cppki.DecodeSignedTRC(rep.Msg.Trc)
	if err != nil {
		return cppki.SignedTRC{}, serrors.Join(errParse, err, "id", id)
	}
	latest := id.Base.IsLatest() && id.Serial.IsLatest()
	if (latest && trc.TRC.ID.ISD != id.ISD) || (!latest && trc.TRC.ID != id) {
		return cppki.SignedTRC{}, serrors.Wrap("received wrong TRC", errValidate,
			"expected", id, "actual", trc.TRC.ID)
	}
	return trc, nil
}

// listChains fetches the chains for the given subjects, following pagination.
// The result contains an entry for every requested subject, even if no chain was
// returned for it. Returned chains that do not belong to a requested subject are
// dropped.
func (f apiFetcher) listChains(ctx context.Context, subjects []subjectKey,
	validity cppki.Validity) (map[subjectKey][][]*x509.Certificate, error) {

	result := make(map[subjectKey][][]*x509.Certificate, len(subjects))
	req := &endhost.ListChainsRequest{
		Subjects: make([]*endhost.Subject, 0, len(subjects)),
	}
	for _, s := range subjects {
		result[s] = nil
		req.Subjects = append(req.Subjects, &endhost.Subject{
			IsdAs:        uint64(s.ia),
			SubjectKeyId: []byte(s.subjectKeyID),
		})
	}
	if !validity.IsZero() {
		req.AtLeastValidSince = uint32(validity.NotBefore.Unix())
		req.AtLeastValidUntil = uint32(validity.NotAfter.Unix())
	}
	for {
		next, err := f.listChainsPage(ctx, req, result)
		if err != nil {
			return nil, err
		}
		if next == "" {
			return result, nil
		}
		req.PageToken = next
	}
}

// listChainsPage fetches one page of chains and adds the chains of requested
// subjects to result. It returns the token of the next page.
func (f apiFetcher) listChainsPage(ctx context.Context, req *endhost.ListChainsRequest,
	result map[subjectKey][][]*x509.Certificate) (_ string, err error) {

	defer func() { metricListChainsTotal.Increment(err) }()
	rep, err := f.client.ListChains(ctx, connect.NewRequest(req))
	if err != nil {
		return "", serrors.Wrap("on ListChains", err)
	}
	for _, c := range rep.Msg.Chains {
		chains, _, err := trustgrpc.RepToChains(
			[]*cppb.Chain{{AsCert: c.AsCert, CaCert: c.CaCert}},
		)
		if err != nil {
			return "", serrors.Join(errParse, err)
		}
		chain := chains[0]
		// Derive the subject from the certificate itself, not from the
		// (unauthenticated) subject field of the response.
		ia, err := cppki.ExtractIA(chain[0].Subject)
		if err != nil {
			return "", serrors.Wrap("extracting ISD-AS from AS certificate",
				serrors.Join(errParse, err))
		}
		key := subjectKey{ia: ia, subjectKeyID: string(chain[0].SubjectKeyId)}
		if _, requested := result[key]; requested {
			result[key] = append(result[key], chain)
		}
	}
	return rep.Msg.NextPageToken, nil
}

// filterValidity returns the chains whose AS certificate covers validity.
func filterValidity(chains [][]*x509.Certificate,
	validity cppki.Validity) [][]*x509.Certificate {

	if validity.IsZero() {
		return chains
	}
	var filtered [][]*x509.Certificate
	for _, chain := range chains {
		v := cppki.Validity{NotBefore: chain[0].NotBefore, NotAfter: chain[0].NotAfter}
		if v.Covers(validity) {
			filtered = append(filtered, chain)
		}
	}
	return filtered
}
