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
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/endhost/token"
	"github.com/scionproto/scion/pkg/log"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"
	"github.com/scionproto/scion/private/storage"
	"github.com/scionproto/scion/private/trust"
)

type ConnectOption func(*connectOptions)
type connectOptions struct {
	// disable tls for all requests
	insecure bool
	// loads trcs from provided folder
	trcDir          string
	localIA         addr.IA
	localIASelector func(*Underlays) addr.IA
	// tls client certificate, might be required for drkey requests
	tlsCertificate *tls.Certificate
	tokenProvider  token.Provider
	localIP        net.IP
	trustOptions   []TrustServiceOption
}

// Disables all TLS verifications. Implies allow insecure, including sending
// the token of a token provider over plain HTTP.
func WithInsecureConnection() ConnectOption {
	return func(o *connectOptions) {
		o.insecure = true
	}
}

// Specify TRCs folder.
// If not provided, it will search for TRCs in the folder /etc/scion/certs.
func WithCertsDir(dir string) ConnectOption {
	return func(o *connectOptions) {
		o.trcDir = dir
	}
}

// Defines the local IA to use. If the provided IA is not valid,
// an error is thrown.
func WithLocalIA(ia addr.IA) ConnectOption {
	return func(o *connectOptions) {
		o.localIA = ia
	}
}

// Alternative way to choose the local IA. Cannot be used together with the
// WithLocalIA option. The provided function is not allowed to modify
// the provided Underlays.
func WithLocalIASelector(f func(*Underlays) addr.IA) ConnectOption {
	return func(o *connectOptions) {
		o.localIASelector = f
	}
}

// WithTokenProvider configures the provider used to obtain the bearer token
// that is sent with every request to the endhost API. If the server rejects a
// token with 401 Unauthorized, the provider is invalidated and the request is
// retried once with a fresh token.
//
// The caller retains ownership of the provider: Connector.Close does not
// close it. A nil provider disables authentication.
func WithTokenProvider(provider token.Provider) ConnectOption {
	return func(o *connectOptions) {
		o.tokenProvider = provider
	}
}

// Passes the provided options to the TrustService, e.g., WithoutTRCBootstrap.
func WithTrustServiceOptions(opts ...TrustServiceOption) ConnectOption {
	return func(o *connectOptions) {
		o.trustOptions = append(o.trustOptions, opts...)
	}
}

// Sets the local IP when dialing.
func WithLocalIP(ip net.IP) ConnectOption {
	return func(o *connectOptions) {
		o.localIP = ip
	}
}

// If provided, the underlying http client will provide this certificate for mTLS
// if requested by the server.
func WithClientCert(certs []*x509.Certificate, privKey crypto.PrivateKey) ConnectOption {
	return func(o *connectOptions) {
		var chain [][]byte
		for _, c := range certs {
			chain = append(chain, c.Raw)
		}
		o.tlsCertificate = &tls.Certificate{
			Certificate: chain,
			PrivateKey:  privKey,
		}
	}
}

type authTransport struct {
	tokenProvider token.Provider
	base          http.RoundTripper
	// allowCleartext permits sending the token over plain HTTP to
	// non-loopback addresses (WithInsecureConnection).
	allowCleartext bool
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.tokenProvider == nil {
		return t.base.RoundTrip(req)
	}
	if !t.allowCleartext && !token.ConfidentialURL(req.URL) {
		return nil, serrors.New("refusing to send endhost API token over an insecure "+
			"connection; use https or WithInsecureConnection", "url", req.URL.Redacted())
	}
	tok, err := t.tokenProvider.Token(req.Context())
	if err != nil {
		return nil, serrors.Wrap("obtaining endhost API token", err)
	}
	resp, err := t.base.RoundTrip(withBearer(req, tok))
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}

	// The token was rejected. Invalidate it and retry once with a fresh token,
	// provided the request body can be replayed.
	hasBody := req.Body != nil && req.Body != http.NoBody
	if hasBody && req.GetBody == nil {
		return resp, nil
	}
	if err := t.tokenProvider.Invalidate(); err != nil {
		log.Debug("Invalidating endhost API token failed", "err", err)
		return resp, nil
	}
	newTok, err := t.tokenProvider.Token(req.Context())
	if err != nil || newTok == tok {
		// No better token available; report the original 401.
		return resp, nil
	}
	retry := withBearer(req, newTok)
	if hasBody {
		body, err := req.GetBody()
		if err != nil {
			return resp, nil
		}
		retry.Body = body
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return t.base.RoundTrip(retry)
}

// withBearer returns a clone of req with the Authorization header set.
func withBearer(req *http.Request, tok string) *http.Request {
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+tok)
	return req
}

func (c *Connector) setupWebPKI(ctx context.Context, clientCerts []tls.Certificate, dialContext func(ctx context.Context, network string, addr string) (net.Conn, error),
	options *connectOptions) error {
	var err error
	c.httpClient = &http.Client{
		Transport: &authTransport{
			tokenProvider: c.tokenProvider,
			base: &http.Transport{
				DialContext: dialContext,
				TLSClientConfig: &tls.Config{
					Certificates: clientCerts,
				},
			},
		},
	}
	c.UnderlayService = NewUnderlayService(c.api, c.httpClient)
	c.Topology, err = c.loadTopology(ctx, options.localIA, options.localIASelector)
	if err != nil {
		return err
	}
	c.initServices(options)
	return nil
}
func (c *Connector) setupSCIONPKI(ctx context.Context, clientCerts []tls.Certificate, dialContext func(ctx context.Context, network string, addr string) (net.Conn, error),
	options *connectOptions) error {
	u, err := url.Parse(c.api)
	if err != nil {
		return err
	}
	endhostApiAddr, err := net.ResolveTCPAddr("tcp", u.Host)
	if err != nil {
		return err
	}
	localIA := options.localIA
	tlsVerifier := trust.NewTLSCryptoVerifier(c.trustDB)

	if localIA.IsZero() {
		// since localIA is not specified, we have to query for underlays without being able to
		// use tlsVerifier.VerifyConnection since this would require setting ServerName
		c.httpClient = &http.Client{
			Transport: &authTransport{
				tokenProvider: c.tokenProvider,
				base: &http.Transport{
					TLSClientConfig: &tls.Config{
						InsecureSkipVerify:    true,
						VerifyPeerCertificate: tlsVerifier.VerifyServerCertificate,
						Certificates:          clientCerts,
					},
					DialContext: dialContext,
				},
			},
		}
		c.UnderlayService = NewUnderlayService(c.api, c.httpClient)
		c.Topology, err = c.loadTopology(ctx, options.localIA, options.localIASelector)
		if err != nil {
			return err
		}
		// now we know the local IA, so we can modify the tls configuration
		c.httpClient = &http.Client{
			Transport: &authTransport{
				tokenProvider: c.tokenProvider,
				base: &http.Transport{
					TLSClientConfig: &tls.Config{
						InsecureSkipVerify:    true,
						VerifyConnection:      tlsVerifier.VerifyConnection,
						VerifyPeerCertificate: tlsVerifier.VerifyServerCertificate,
						Certificates:          clientCerts,
						ServerName: fmt.Sprintf("%s,%s", c.Topology.LocalIA,
							endhostApiAddr.IP.String()),
					},
					DialContext: dialContext,
				},
			},
		}
	} else {
		c.httpClient = &http.Client{
			Transport: &authTransport{
				tokenProvider: c.tokenProvider,
				base: &http.Transport{
					TLSClientConfig: &tls.Config{
						InsecureSkipVerify:    true,
						VerifyConnection:      tlsVerifier.VerifyConnection,
						VerifyPeerCertificate: tlsVerifier.VerifyServerCertificate,
						Certificates:          clientCerts,
						ServerName: fmt.Sprintf("%s,%s", localIA,
							endhostApiAddr.IP.String()),
					},
					DialContext: dialContext,
				},
			},
		}
		c.UnderlayService = NewUnderlayService(c.api, c.httpClient)
		c.Topology, err = c.loadTopology(ctx, options.localIA, options.localIASelector)
		if err != nil {
			return err
		}
	}
	c.initServices(options)
	return nil
}

// EnvAPI is the environment variable consulted by NewConnectorFromEnv for the
// endhost API URL.
const EnvAPI = "SCION_ENDHOST_API"

// NewConnectorFromEnv creates a Connector configured from the environment.
// The endhost API URL is read from SCION_ENDHOST_API. Unless opts contain
// WithTokenProvider, the token provider is discovered with token.Default
// (see package token for the consulted variables); if none is configured,
// requests are sent without authentication. A token provider created by this
// function is owned by the Connector and closed by Connector.Close.
//
// Explicitly passed opts take precedence over values from the environment.
func NewConnectorFromEnv(ctx context.Context, opts ...ConnectOption) (*Connector, error) {
	api := os.Getenv(EnvAPI)
	if api == "" {
		return nil, serrors.New("environment variable not set", "var", EnvAPI)
	}
	explicit := &connectOptions{}
	for _, opt := range opts {
		opt(explicit)
	}
	var owned token.Provider
	if explicit.tokenProvider == nil {
		tp, err := token.Default()
		switch {
		case errors.Is(err, token.ErrNotConfigured):
		case err != nil:
			return nil, serrors.Wrap("loading endhost API token provider", err)
		default:
			owned = tp
			opts = append([]ConnectOption{WithTokenProvider(tp)}, opts...)
		}
	}
	c, err := NewConnector(ctx, api, opts...)
	if err != nil {
		if owned != nil {
			_ = owned.Close()
		}
		return nil, err
	}
	c.ownedTokenProvider = owned
	return c, nil
}

// NewConnector initializes the endhost API connector using the provided api URL.
// Connecting to an endhost API server that uses the SCION PKI for its server certificate is only possible
// if the necessary TRC is already available locally.
func NewConnector(ctx context.Context, api string, opts ...ConnectOption) (*Connector, error) {
	options := &connectOptions{}
	for _, opt := range opts {
		opt(options)
	}

	c := &Connector{
		api:           api,
		tokenProvider: options.tokenProvider,
	}
	clientCerts := []tls.Certificate{}
	if options.tlsCertificate != nil {
		clientCerts = append(clientCerts, *options.tlsCertificate)
	}
	var err error
	c.trustDB, err = storage.NewInMemoryTrustStorage()
	if err != nil {
		return nil, err
	}
	if options.trcDir == "" {
		options.trcDir = "/etc/scion/certs"
	}
	trcLoaded := false
	folderInfo, err := os.Stat(options.trcDir)
	if err == nil && folderInfo.IsDir() {
		// Load TRC from local folder
		trcLoader := trust.TRCLoader{
			Dir: options.trcDir,
			DB:  c.trustDB,
		}
		loadResult, err := trcLoader.Load(ctx)
		if err != nil {
			return nil, err
		}
		trcLoaded = len(loadResult.Loaded)+len(loadResult.Ignored) != 0
	}
	var dialContext func(ctx context.Context, network string, addr string) (net.Conn, error)
	if options.localIP != nil {
		dialer := net.Dialer{
			LocalAddr: &net.TCPAddr{
				IP: options.localIP,
			},
		}
		dialContext = dialer.DialContext
	}

	if options.insecure {
		log.Debug("setting up endhost-api client in insecure mode")
		// accept any TLS certificate or non-tls connection
		c.httpClient = &http.Client{
			Transport: &authTransport{
				tokenProvider:  c.tokenProvider,
				allowCleartext: true,
				base: &http.Transport{
					TLSClientConfig: &tls.Config{
						InsecureSkipVerify: true,
						Certificates:       clientCerts,
					},
					DialContext: dialContext,
				},
			},
		}
		c.UnderlayService = NewUnderlayService(c.api, c.httpClient)
		c.Topology, err = c.loadTopology(ctx, options.localIA, options.localIASelector)
		if err != nil {
			return nil, err
		}
		c.initServices(options)
		return c, nil
	}

	// If trcs were loaded, we first try to connect using the SCION PKI.
	// If this fails, we try to connect using the normal web PKI.
	// The SCION PKI is only tried if TRCs were loaded.
	if trcLoaded {
		err = c.setupSCIONPKI(ctx, clientCerts, dialContext, options)
		if err == nil {
			log.Debug("successfully connected to endhost api server using SCION PKI")
			return c, nil
		}
		log.Debug("connecting to endhost api server using SCION PKI failed", "err", err)
	}
	err = c.setupWebPKI(ctx, clientCerts, dialContext, options)
	if err != nil {
		log.Debug("connecting to endhost api server using Web PKI failed", "err", err)
		return nil, err
	}
	log.Debug("successfully connected to endhost api server using web PKI")
	return c, nil
}

type Connector struct {
	api             string
	httpClient      *http.Client
	trustDB         storage.TrustDB
	Topology        snet.Topology
	UnderlayService *UnderlayService
	PathService     *PathService
	TrustService    *TrustService
	DRKeyService    *DRKeyService
	tokenProvider   token.Provider
	// ownedTokenProvider is closed by Close. It is only set if the Connector
	// created the token provider itself (see NewConnectorFromEnv).
	ownedTokenProvider token.Provider
	// localMTU is the AS-internal MTU of the local AS, 0 if unknown.
	localMTU uint16
}

// initServices initializes the trust, path and DRKey services. It must be called
// after the HTTP client and the topology have been set up.
func (c *Connector) initServices(options *connectOptions) {
	c.TrustService = NewTrustService(c.api, c.trustDB, c.httpClient, options.trustOptions...)
	c.PathService = NewPathService(c.api, c.Topology, c.localMTU, c.httpClient,
		c.TrustService)
	c.DRKeyService = NewDRKeyService(c.api, c.httpClient)
}

// loadTopology is called from NewConnector. It uses the underlay service to determine
// the local IA, its UDP underlay routers, and its MTU, and returns the resulting
// snet.Topology. The local IA is, in order of precedence, the one requested with
// WithLocalIA, the one chosen by the WithLocalIASelector function, or the first
// local IA offered by the endhost API.
func (c *Connector) loadTopology(ctx context.Context, localIA addr.IA,
	iaSelector func(*Underlays) addr.IA) (snet.Topology, error) {

	underlays, err := c.UnderlayService.ListUnderlays(ctx, localIA)
	if err != nil {
		return snet.Topology{}, err
	}
	candidates := underlays.LocalIAs()
	if len(candidates) == 0 {
		return snet.Topology{}, serrors.New("no local AS offered by endhost API")
	}
	switch {
	case !localIA.IsZero():
		// Explicitly requested with WithLocalIA.
	case iaSelector != nil:
		localIA = iaSelector(underlays)
	default:
		localIA = candidates[0]
	}
	if !slices.Contains(candidates, localIA) {
		return snet.Topology{}, serrors.New("local AS not offered by endhost API",
			"isd_as", localIA, "offered", candidates)
	}

	topo := snet.Topology{LocalIA: localIA}
	interfaces := make(map[uint16]netip.AddrPort)
	c.localMTU = 0
	if underlays.Udp != nil {
		c.localMTU, _ = underlays.Udp.MTU(localIA)
		portRangeSet := false
		for _, router := range underlays.Udp.Routers {
			if router.IA != localIA {
				continue
			}
			for _, ifID := range router.Interfaces {
				interfaces[ifID] = router.Address
			}
			// snet supports a single, AS-wide port range. If the local AS has
			// only a SNAP underlay, the port range stays unset.
			if !portRangeSet {
				topo.PortRange = router.PortRange
				portRangeSet = true
			} else if topo.PortRange != router.PortRange {
				log.FromCtx(ctx).Info("Routers announce different port ranges, using first",
					"used", topo.PortRange, "ignored", router.PortRange,
					"router", router.Address)
			}
		}
	}
	topo.Interface = func(ifID uint16) (netip.AddrPort, bool) {
		a, ok := interfaces[ifID]
		return a, ok
	}
	// TODO: configure SNAP endpoints
	return topo, nil
}

func (c *Connector) Close() error {
	var err error
	if c.PathService != nil {
		err = c.PathService.Close()
	}
	if c.trustDB != nil {
		err2 := c.trustDB.Close()
		if err2 != nil {
			err = serrors.Join(err2, err)
		}
	}
	if c.ownedTokenProvider != nil {
		if err2 := c.ownedTokenProvider.Close(); err2 != nil {
			err = serrors.Join(err2, err)
		}
	}
	return err
}
