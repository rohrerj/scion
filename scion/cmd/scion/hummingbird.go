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

package main

import (
	"context"
	"math"
	"os"
	"time"

	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/hummingbird/marketplace"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
)

const hummingbirdUsage = "Send the packets over a Hummingbird reservation path " +
	"obtained from the marketplace."

// hummingbirdReservation obtains a Hummingbird reservation for the given path
// from the marketplace.
func hummingbirdReservation(
	ctx context.Context,
	p snet.Path,
	sd daemon.Connector,
	topo snet.Topology,
) (*snetpath.Reservation, error) {
	if _, ok := p.Dataplane().(snetpath.SCION); !ok {
		return nil, serrors.New("hummingbird requires a SCION path to the destination")
	}
	jwt, found := os.LookupEnv("SCION_MARKETPLACE_JWT")
	if !found {
		return nil, serrors.New("jwt not configured")
	}
	address, found := os.LookupEnv("SCION_MARKETPLACE_ADDRESS")
	if !found {
		return nil, serrors.New("marketplace address not configured")
	}
	now := time.Now()
	resPath, err := marketplace.OneShotReservation(
		ctx,
		p,
		jwt,
		daemon.Querier{Connector: sd, IA: topo.LocalIA},
		topo,
		true,
		marketplace.ReservationRequest{
			MarketplaceAddress: address,
			BwInKbps:           10,
			StartsAt:           now,
			StopsAt:            now.Add(time.Second * 10),
			MaxPrice:           math.MaxUint64,
			CombineAssets:      false,
			BuyMode:            marketplace.FailOnError,
			FetchExisting:      false,
		},
	)
	if err != nil {
		return nil, serrors.Wrap("obtaining hummingbird reservation", err)
	}
	return resPath, nil
}
