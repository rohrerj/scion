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
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/scionproto/scion/pkg/drkey"
	"github.com/scionproto/scion/pkg/endhost"
	"github.com/scionproto/scion/pkg/private/serrors"
	endhostpb "github.com/scionproto/scion/pkg/proto/endhost"
	"github.com/scionproto/scion/pkg/proto/endhost/v1/endhostconnect"
)

func TestResultFromErr(t *testing.T) {
	testCases := map[string]struct {
		err    error
		result string
	}{
		"nil":          {nil, "ok_success"},
		"parse":        {serrors.Join(endhost.ErrParse, errors.New("x")), "err_parse"},
		"validate":     {serrors.Wrap("MTU out of range", endhost.ErrValidate), "err_validate"},
		"verify":       {serrors.Wrap("outer", endhost.ErrVerify), "err_verify"},
		"ctx canceled": {serrors.Wrap("outer", context.Canceled), "err_canceled"},
		"ctx deadline": {context.DeadlineExceeded, "err_timeout"},
		"unimplemented": {
			serrors.Wrap("on GetTrc", connect.NewError(connect.CodeUnimplemented, nil)),
			"err_unimplemented",
		},
		"unavailable": {
			connect.NewError(connect.CodeUnavailable, nil), "err_unavailable",
		},
		"not found": {connect.NewError(connect.CodeNotFound, nil), "err_not_found"},
		"denied": {
			connect.NewError(connect.CodePermissionDenied, nil), "err_unauthorized",
		},
		"other": {errors.New("x"), "err_not_classified"},
	}
	for name, tc := range testCases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.result, endhost.ResultFromErr(tc.err))
		})
	}
}

// counterValue returns the value of the counter with the given name and result
// label from the default registry.
func counterValue(t *testing.T, name, result string) float64 {
	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() != name {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "result" && l.GetValue() == result {
					return m.GetCounter().GetValue()
				}
			}
		}
	}
	return 0
}

// counterTotal returns the value of the unlabeled counter with the given name.
func counterTotal(t *testing.T, name string) float64 {
	families, err := prometheus.DefaultGatherer.Gather()
	require.NoError(t, err)
	for _, f := range families {
		if f.GetName() == name && len(f.GetMetric()) == 1 {
			return f.GetMetric()[0].GetCounter().GetValue()
		}
	}
	return 0
}

func TestRequestMetrics(t *testing.T) {
	ctx := context.Background()
	t.Run("invalid underlay response counted as error", func(t *testing.T) {
		const name = "endhost_api_list_underlays_requests_total"
		rep := testUnderlays()
		rep.Udp.LocalAses[0].Mtu = 1 << 16
		us := endhost.NewUnderlayService(startUnderlayServer(t, rep), http.DefaultClient)

		before := counterValue(t, name, "err_validate")
		beforeOK := counterValue(t, name, "ok_success")
		_, err := us.ListUnderlays(ctx, 0)
		require.Error(t, err)
		assert.Equal(t, before+1, counterValue(t, name, "err_validate"))
		assert.Equal(t, beforeOK, counterValue(t, name, "ok_success"))
	})

	t.Run("invalid DRKey response", func(t *testing.T) {
		const name = "endhost_api_as_host_key_requests_total"
		now := time.Now()
		testCases := map[string]*endhostpb.DRKeyASHostResponse{
			"short key": {
				EpochBegin: timestamppb.New(now),
				EpochEnd:   timestamppb.New(now.Add(time.Hour)),
				Key:        []byte{1, 2, 3},
			},
			"missing epoch": {Key: make([]byte, 16)},
			"reversed epoch": {
				EpochBegin: timestamppb.New(now.Add(time.Hour)),
				EpochEnd:   timestamppb.New(now),
				Key:        make([]byte, 16),
			},
		}
		for name2, rep := range testCases {
			t.Run(name2, func(t *testing.T) {
				mux := http.NewServeMux()
				mux.Handle(endhostconnect.NewDRKeyServiceHandler(fakeDRKeyServer{rep: rep}))
				server := httptest.NewServer(mux)
				t.Cleanup(server.Close)

				before := counterValue(t, name, "err_validate")
				ds := endhost.NewDRKeyService(server.URL, server.Client())
				_, err := ds.ASHostKey(ctx, drkey.ASHostMeta{})
				assert.Error(t, err)
				assert.Equal(t, before+1, counterValue(t, name, "err_validate"))
			})
		}
	})
}

type fakeDRKeyServer struct {
	endhostconnect.UnimplementedDRKeyServiceHandler
	rep *endhostpb.DRKeyASHostResponse
}

func (s fakeDRKeyServer) DRKeyASHost(context.Context,
	*connect.Request[endhostpb.DRKeyASHostRequest]) (
	*connect.Response[endhostpb.DRKeyASHostResponse], error) {

	return connect.NewResponse(s.rep), nil
}
