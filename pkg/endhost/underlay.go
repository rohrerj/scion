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
	"math"
	"net/http"
	"net/netip"
	"slices"

	"connectrpc.com/connect"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/pkg/proto/endhost/v1/endhostconnect"
	"github.com/scionproto/scion/pkg/snet"
)

// UnderlayService discovers the underlays offered by the endhost API.
type UnderlayService struct {
	client endhostconnect.UnderlayServiceClient
}

func NewUnderlayService(url string, httpClient *http.Client) *UnderlayService {
	return &UnderlayService{
		client: endhostconnect.NewUnderlayServiceClient(httpClient, url),
	}
}

// Underlays are the underlays available to the endhost. A nil entry means the
// underlay is not offered.
type Underlays struct {
	Udp  *UdpUnderlay
	Snap *SnapUnderlay
}

// UdpUnderlay is the UDP/IP underlay consisting of the SCION routers of the local ASes.
type UdpUnderlay struct {
	Routers []UdpRouter
	// LocalASes are the local ASes served by this underlay, in the order returned
	// by the endhost API. An AS is listed even if none of its routers is available.
	LocalASes []LocalAS
}

// LocalAS is a local SCION AS of the UDP/IP underlay.
type LocalAS struct {
	IA addr.IA
	// MTU is the maximum size in bytes of a SCION packet (SCION headers and
	// payload) inside the AS.
	MTU uint16
}

// UdpRouter is the internal interface of a SCION router.
type UdpRouter struct {
	IA      addr.IA
	Address netip.AddrPort
	// Interfaces are the external SCION interface IDs of the router.
	Interfaces []uint16
	// PortRange is the inclusive range of directly dispatched ports. For
	// destination ports outside the range, the router sends to port 30041.
	PortRange snet.TopologyPortRange
}

// SnapUnderlay is the SNAP underlay consisting of possibly multiple SNAPs.
type SnapUnderlay struct {
	Snaps []Snap
}

// Snap is a SNAP control plane API endpoint and the ASes it serves.
type Snap struct {
	// Address (host:port) of the SNAP control plane API.
	Address string
	IsdASes []addr.IA
}

// LocalIAs returns all local ISD-ASes offered by any underlay, without duplicates.
// The ASes explicitly listed by the UDP underlay come first, followed by the ASes
// only referenced by UDP routers and SNAPs.
func (u *Underlays) LocalIAs() []addr.IA {
	var ias []addr.IA
	add := func(ia addr.IA) {
		if !slices.Contains(ias, ia) {
			ias = append(ias, ia)
		}
	}
	if u.Udp != nil {
		for _, as := range u.Udp.LocalASes {
			add(as.IA)
		}
		for _, r := range u.Udp.Routers {
			add(r.IA)
		}
	}
	if u.Snap != nil {
		for _, s := range u.Snap.Snaps {
			for _, ia := range s.IsdASes {
				add(ia)
			}
		}
	}
	return ias
}

// MTU returns the AS-internal MTU of the given local AS, if known.
func (u *UdpUnderlay) MTU(ia addr.IA) (uint16, bool) {
	for _, as := range u.LocalASes {
		if as.IA == ia {
			return as.MTU, true
		}
	}
	return 0, false
}

// ListUnderlays returns the underlays for the given local ISD-AS. If ia is zero,
// the underlays of all local ASes are returned.
func (u *UnderlayService) ListUnderlays(ctx context.Context,
	ia addr.IA) (_ *Underlays, err error) {

	defer func() { metricListUnderlaysTotal.Increment(err) }()
	req := &endhost.ListUnderlaysRequest{}
	if !ia.IsZero() {
		req.IsdAs = (*uint64)(&ia)
	}
	res, err := u.client.ListUnderlays(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, serrors.Wrap("on ListUnderlays", err)
	}
	underlays := &Underlays{}
	if res.Msg.Udp != nil {
		if underlays.Udp, err = udpUnderlayFromPB(res.Msg.Udp); err != nil {
			return nil, serrors.Wrap("parsing UDP underlay", err)
		}
	}
	if res.Msg.Snap != nil {
		underlays.Snap = snapUnderlayFromPB(res.Msg.Snap)
	}
	return underlays, nil
}

func udpUnderlayFromPB(pb *endhost.UdpUnderlay) (*UdpUnderlay, error) {
	udp := &UdpUnderlay{
		Routers:   make([]UdpRouter, 0, len(pb.Routers)),
		LocalASes: make([]LocalAS, 0, len(pb.LocalAses)),
	}
	for _, as := range pb.LocalAses {
		if as.Mtu > math.MaxUint16 {
			return nil, serrors.Wrap("MTU out of range", errValidate,
				"isd_as", addr.IA(as.IsdAs), "mtu", as.Mtu)
		}
		udp.LocalASes = append(udp.LocalASes, LocalAS{IA: addr.IA(as.IsdAs), MTU: uint16(as.Mtu)})
	}
	for _, r := range pb.Routers {
		address, err := netip.ParseAddrPort(r.Address)
		if err != nil {
			return nil, serrors.Join(errParse, err, "address", r.Address)
		}
		router := UdpRouter{
			IA:         addr.IA(r.IsdAs),
			Address:    address,
			Interfaces: make([]uint16, 0, len(r.Interfaces)),
			// If not set, all ports are directly dispatched.
			PortRange: snet.TopologyPortRange{Start: 0, End: math.MaxUint16},
		}
		for _, ifID := range r.Interfaces {
			if ifID > math.MaxUint16 {
				return nil, serrors.Wrap("interface ID out of range", errValidate,
					"address", r.Address, "interface", ifID)
			}
			router.Interfaces = append(router.Interfaces, uint16(ifID))
		}
		if ports := r.DirectPorts; ports != nil {
			if ports.Start > ports.End || ports.End > math.MaxUint16 {
				return nil, serrors.Wrap("invalid port range", errValidate,
					"address", r.Address, "start", ports.Start, "end", ports.End)
			}
			router.PortRange = snet.TopologyPortRange{
				Start: uint16(ports.Start),
				End:   uint16(ports.End),
			}
		}
		udp.Routers = append(udp.Routers, router)
	}
	return udp, nil
}

func snapUnderlayFromPB(pb *endhost.SnapUnderlay) *SnapUnderlay {
	snap := &SnapUnderlay{Snaps: make([]Snap, 0, len(pb.Snaps))}
	for _, s := range pb.Snaps {
		ias := make([]addr.IA, 0, len(s.IsdAses))
		for _, ia := range s.IsdAses {
			ias = append(ias, addr.IA(ia))
		}
		snap.Snaps = append(snap.Snaps, Snap{Address: s.Address, IsdASes: ias})
	}
	return snap
}
