// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0

package common

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewInsecureTLSClient_NegotiatesHybridCurve(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.SecP384r1MLKEM1024,
		},
	}
	srv.StartTLS()
	defer srv.Close()

	cli := NewInsecureTLSClient(nil)
	resp, err := cli.HTTPClient.Get(srv.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.NotNil(t, resp.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	assert.Equal(t, tls.SecP384r1MLKEM1024, resp.TLS.CurveID)
}

func TestNewInsecureTLSClientWithCurves_PinsCNSACurve(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
		},
	}
	srv.StartTLS()
	defer srv.Close()

	cli := NewInsecureTLSClientWithCurves(nil, []tls.CurveID{tls.SecP384r1MLKEM1024})
	resp, err := cli.HTTPClient.Get(srv.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	require.NotNil(t, resp.TLS)
	assert.Equal(t, tls.SecP384r1MLKEM1024, resp.TLS.CurveID)
}
