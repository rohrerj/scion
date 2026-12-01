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
	"errors"
	"fmt"

	"connectrpc.com/connect"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/scionproto/scion/pkg/metrics"
	"github.com/scionproto/scion/pkg/private/prom"
	"github.com/scionproto/scion/pkg/private/serrors"
)

// Result label values not covered by the prom package.
const (
	// resultCanceled is used if the caller canceled the request.
	resultCanceled = "err_canceled"
	// resultUnimplemented is used if the endhost API does not implement the RPC.
	resultUnimplemented = "err_unimplemented"
	// resultUnauthorized is used if the endhost API rejected the client.
	resultUnauthorized = "err_unauthorized"
)

// Sentinel errors that classify failures that are not RPC errors, e.g., failures
// after the RPC itself succeeded. Wrap them with serrors.Join or use them as the
// cause in serrors.Wrap so that resultFromErr can classify the error.
var (
	// errParse indicates that the response could not be decoded.
	errParse = errors.New("malformed response")
	// errValidate indicates that the response was decoded but is invalid, e.g.,
	// values are out of range or do not match the request.
	errValidate = errors.New("invalid response")
	// errVerify indicates that cryptographic verification failed.
	errVerify = errors.New("verification failed")
	// errDB indicates that accessing the local trust DB failed.
	errDB = errors.New("trust DB error")
)

var (
	metricListUnderlaysTotal = newRequestMetric("list_underlays", "ListUnderlays",
		prom.LabelResult)
	metricListSegmentsTotal = newRequestMetric("list_segments", "ListSegments",
		prom.LabelResult, prom.LabelDst)
	metricListChainsTotal  = newRequestMetric("list_chains", "ListChains", prom.LabelResult)
	metricGetTRCTotal      = newRequestMetric("get_trc", "GetTrc", prom.LabelResult)
	metricASHostKeyTotal   = newRequestMetric("as_host_key", "DRKeyASHost", prom.LabelResult)
	metricHostASKeyTotal   = newRequestMetric("host_as_key", "DRKeyHostAS", prom.LabelResult)
	metricHostHostKeyTotal = newRequestMetric("host_host_key", "DRKeyHostHost",
		prom.LabelResult)

	// metricSegmentVerification counts verified path segments by result. Segments
	// that could not be verified at all, e.g., because fetching the certificate
	// chains failed, are counted with the result of that failure.
	metricSegmentVerification = newCounter(
		prometheus.CounterOpts{
			Namespace: "endhost_api",
			Subsystem: "segment_verification",
			Name:      "segments_total",
			Help:      "The number of path segments verified, by result.",
		}, prom.LabelResult)
	// metricUnverifiedSegments counts path segments that were used without
	// verification, because the endhost API does not support it and the caller
	// did not require it with WithRequiredSegVerification.
	metricUnverifiedSegments = newCounter(
		prometheus.CounterOpts{
			Namespace: "endhost_api",
			Subsystem: "segment_verification",
			Name:      "skipped_segments_total",
			Help:      "The number of path segments used without verification.",
		})
	// metricPathsTotal counts path lookups of the PathService by result.
	metricPathsTotal = newCounter(
		prometheus.CounterOpts{
			Namespace: "endhost_api",
			Subsystem: "paths",
			Name:      "requests_total",
			Help:      "The number of path lookups, by result.",
		}, prom.LabelResult)
	// metricTRCBootstrap counts attempts to bootstrap the trust roots of an ISD
	// from the endhost API (trust on first use).
	metricTRCBootstrap = newCounter(
		prometheus.CounterOpts{
			Namespace: "endhost_api",
			Subsystem: "trc_bootstrap",
			Name:      "total",
			Help:      "The number of base TRC bootstraps, by result.",
		}, prom.LabelResult)
)

// requestMetric counts requests to the endhost API by result.
type requestMetric struct {
	requests metrics.Counter
}

// Increment counts one request with the result derived from err. The extra
// labels are label name and value pairs.
func (m requestMetric) Increment(err error, extraLabels ...string) {
	incResult(m.requests, resultFromErr(err), extraLabels...)
}

func incResult(c metrics.Counter, result string, extraLabels ...string) {
	addResult(c, 1, result, extraLabels...)
}

func addResult(c metrics.Counter, n int, result string, extraLabels ...string) {
	if c == nil || n == 0 {
		return
	}
	c.With(append([]string{prom.LabelResult, result}, extraLabels...)...).Add(float64(n))
}

// segmentResult classifies the verification error of a single path segment.
// Errors that are not otherwise classified are verification failures.
func segmentResult(err error) string {
	if r := resultFromErr(err); r != prom.ErrNotClassified {
		return r
	}
	return prom.ErrVerify
}

// resultFromErr classifies err into a result label value.
func resultFromErr(err error) string {
	switch {
	case err == nil:
		return prom.Success
	case errors.Is(err, errParse):
		return prom.ErrParse
	case errors.Is(err, errValidate):
		return prom.ErrValidate
	case errors.Is(err, errVerify):
		return prom.ErrVerify
	case errors.Is(err, errDB):
		return prom.ErrDB
	case errors.Is(err, errVerificationUnsupported):
		return resultUnimplemented
	case errors.Is(err, context.Canceled):
		return resultCanceled
	case errors.Is(err, context.DeadlineExceeded), serrors.IsTimeout(err):
		return prom.ErrTimeout
	}
	// connect.CodeOf returns CodeUnknown for errors that are not connect errors.
	switch connect.CodeOf(err) {
	case connect.CodeCanceled:
		return resultCanceled
	case connect.CodeDeadlineExceeded:
		return prom.ErrTimeout
	case connect.CodeUnimplemented:
		return resultUnimplemented
	case connect.CodeUnavailable, connect.CodeResourceExhausted, connect.CodeAborted:
		// Connect also reports network errors as unavailable.
		return prom.ErrUnavailable
	case connect.CodeNotFound:
		return prom.ErrNotFound
	case connect.CodeInvalidArgument, connect.CodeFailedPrecondition, connect.CodeOutOfRange:
		return prom.ErrInvalidReq
	case connect.CodeUnauthenticated, connect.CodePermissionDenied:
		return resultUnauthorized
	case connect.CodeInternal, connect.CodeDataLoss:
		return prom.ErrInternal
	default:
		return prom.ErrNotClassified
	}
}

func newRequestMetric(subsystem, rpc string, labels ...string) requestMetric {
	return requestMetric{
		requests: newCounter(
			prometheus.CounterOpts{
				Namespace: "endhost_api",
				Subsystem: subsystem,
				Name:      "requests_total",
				Help:      fmt.Sprintf("The number of %s requests, by result.", rpc),
			}, labels...),
	}
}

func newCounter(opts prometheus.CounterOpts, labels ...string) metrics.Counter {
	return metrics.NewPromCounterFrom(opts, labels)
}
