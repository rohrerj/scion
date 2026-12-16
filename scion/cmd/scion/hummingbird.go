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
	"strconv"
	"strings"
	"time"

	"github.com/spf13/pflag"

	"github.com/scionproto/scion/pkg/daemon"
	humm "github.com/scionproto/scion/pkg/hummingbird"
	"github.com/scionproto/scion/pkg/hummingbird/marketplace"
	"github.com/scionproto/scion/pkg/private/serrors"
	"github.com/scionproto/scion/pkg/snet"
	snetpath "github.com/scionproto/scion/pkg/snet/path"
)

const (
	defaultHummingbirdBw       = 10
	defaultHummingbirdDuration = 30 * time.Second
)

const hummingbirdUsage = `Send the packets over a Hummingbird reservation path obtained
from the marketplace. Without a value, the defaults are used. A value must be given with '=':
  --hummingbird=bw=<kbps>,duration=<duration>,ases=<IA>[,<IA>...]
All keys are optional:
  bw        the reserved bandwidth in kbps (default 10)
  duration  how long the reservation lasts, e.g. 30s or 2m (default 30s)
  ases      the ASes of the path to reserve for (default all). Every entry
            after 'ases=' that is not itself a key=value is another IA.
            Prefix all entries with '!' to reserve for all ASes except them.
Example: --hummingbird=bw=100,duration=1m,ases=1-ff00:0:110,1-ff00:0:111`

// hummingbirdFlag is the value of the --hummingbird flag. The zero value is disabled.
type hummingbirdFlag struct {
	enabled  bool
	raw      string
	bwKbps   uint32
	duration time.Duration
	ases     *humm.ASFilter
}

var _ pflag.Value = (*hummingbirdFlag)(nil)

// registerHummingbirdFlag registers --hummingbird, which may be given without a value.
func registerHummingbirdFlag(fs *pflag.FlagSet, f *hummingbirdFlag) {
	fs.Var(f, "hummingbird", hummingbirdUsage)
	fs.Lookup("hummingbird").NoOptDefVal = "default"
}

func (f *hummingbirdFlag) Type() string { return "options" }

func (f *hummingbirdFlag) String() string {
	if f == nil || !f.enabled {
		return ""
	}
	return f.raw
}

func (f *hummingbirdFlag) Set(raw string) error {
	parsed := hummingbirdFlag{
		enabled:  true,
		raw:      raw,
		bwKbps:   defaultHummingbirdBw,
		duration: defaultHummingbirdDuration,
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "default" {
		*f = parsed
		return nil
	}
	var ases []string
	inASes := false
	seen := map[string]bool{}
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.TrimSpace(tok)
		key, val, isKV := strings.Cut(tok, "=")
		if !isKV {
			if !inASes {
				return serrors.New("hummingbird option is not key=value", "option", tok)
			}
			ases = append(ases, tok)
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if seen[key] {
			return serrors.New("hummingbird option given twice", "option", key)
		}
		seen[key] = true
		inASes = false
		switch key {
		case "bw":
			bw, err := strconv.ParseUint(val, 10, 32)
			if err != nil || bw == 0 {
				return serrors.New("invalid hummingbird bandwidth, want kbps > 0", "bw", val)
			}
			parsed.bwKbps = uint32(bw)
		case "duration":
			d, err := time.ParseDuration(val)
			if err != nil || d <= 0 {
				return serrors.New("invalid hummingbird duration, want e.g. 30s", "duration", val)
			}
			parsed.duration = d
		case "ases":
			inASes = true
			ases = append(ases, val)
		default:
			return serrors.New("unknown hummingbird option, want bw, duration or ases",
				"option", key)
		}
	}
	filter, err := humm.ParseASFilter(strings.Join(ases, ","))
	if err != nil {
		return serrors.Wrap("parsing hummingbird ases", err)
	}
	parsed.ases = filter
	*f = parsed
	return nil
}

// hummingbirdReservation obtains a Hummingbird reservation for the given path
// from the marketplace.
func hummingbirdReservation(
	ctx context.Context,
	p snet.Path,
	sd daemon.Connector,
	topo snet.Topology,
	opts *hummingbirdFlag,
) (*snetpath.Reservation, error) {
	if _, ok := p.Dataplane().(snetpath.SCION); !ok {
		return nil, serrors.New("hummingbird requires a SCION path to the destination")
	}
	if p.Metadata() == nil {
		return nil, serrors.New("hummingbird requires a path with metadata")
	}
	hops := snetpath.InterfacesToBaseHops(p.Metadata().Interfaces)
	selected := opts.ases.MarketSelection(hops)
	if selected != nil && len(selected) == 0 {
		return nil, serrors.New("none of the hummingbird ases is on the path",
			"ases", opts.ases.String())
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
			BwInKbps:           opts.bwKbps,
			StartsAt:           now,
			StopsAt:            now.Add(opts.duration),
			MaxPrice:           math.MaxUint64,
			CombineAssets:      false,
			BuyMode:            marketplace.FailOnError,
			FetchExisting:      false,
			Selected:           selected,
		},
	)
	if err != nil {
		return nil, serrors.Wrap("obtaining hummingbird reservation", err)
	}
	return resPath, nil
}
