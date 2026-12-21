// Copyright 2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func generateTestServerCert(t *testing.T) (tlsCert tls.Certificate, certPath string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	tlsCert, err = tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	certPath = filepath.Join(t.TempDir(), "server.pem")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))

	return tlsCert, certPath
}

func TestDefaultHybridCurvePreferences(t *testing.T) {
	prefs := DefaultHybridCurvePreferences()
	expected := []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.CurveP384,
	}
	assert.Equal(t, expected, prefs)

	// Verify callers receive a fresh slice and cannot mutate defaults.
	prefs[0] = tls.CurveP256
	assert.Equal(t, tls.SecP384r1MLKEM1024, DefaultHybridCurvePreferences()[0])
}

func TestNewTLSTransport_NegotiatesHybridCurve(t *testing.T) {
	cert, certPath := generateTestServerCert(t)

	tests := []struct {
		name          string
		serverCurves  []tls.CurveID
		expectedCurve tls.CurveID
	}{
		{
			name:          "SecP384r1MLKEM1024 hybrid server",
			serverCurves:  []tls.CurveID{tls.SecP384r1MLKEM1024},
			expectedCurve: tls.SecP384r1MLKEM1024,
		},
		{
			name: "multi-hybrid RFC 10024 server",
			serverCurves: []tls.CurveID{
				tls.SecP384r1MLKEM1024,
				tls.X25519MLKEM768,
				tls.SecP256r1MLKEM768,
			},
			expectedCurve: tls.X25519MLKEM768,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			srv.TLS = &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: tc.serverCurves,
			}
			srv.StartTLS()
			defer srv.Close()

			transport, err := NewTLSTransport([]string{certPath})
			require.NoError(t, err)

			client := &http.Client{Transport: transport}
			resp, err := client.Get(srv.URL)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			require.NotNil(t, resp.TLS)
			assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
			assert.Equal(t, tc.expectedCurve, resp.TLS.CurveID)
		})
	}
}

func TestNewTLSTransport_FallsBackToClassicalServer(t *testing.T) {
	cert, certPath := generateTestServerCert(t)

	tests := []struct {
		name            string
		serverTLS       *tls.Config
		expectedVersion uint16
		expectedCurve   tls.CurveID
	}{
		{
			name: "classical TLS 1.3 server",
			serverTLS: &tls.Config{
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.CurveP384},
			},
			expectedVersion: tls.VersionTLS13,
			expectedCurve:   tls.CurveP384,
		},
		{
			name: "legacy TLS 1.2 server",
			serverTLS: &tls.Config{ // nolint: gosec
				Certificates:     []tls.Certificate{cert},
				MinVersion:       tls.VersionTLS12,
				MaxVersion:       tls.VersionTLS12,
				CurvePreferences: []tls.CurveID{tls.CurveP384},
			},
			expectedVersion: tls.VersionTLS12,
			expectedCurve:   tls.CurveP384,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			srv.TLS = tc.serverTLS
			srv.StartTLS()
			defer srv.Close()

			transport, err := NewTLSTransport([]string{certPath})
			require.NoError(t, err)

			client := &http.Client{Transport: transport}
			resp, err := client.Get(srv.URL)
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()

			require.NotNil(t, resp.TLS)
			assert.Equal(t, tc.expectedVersion, resp.TLS.Version)
			assert.Equal(t, tc.expectedCurve, resp.TLS.CurveID)
		})
	}
}

func TestNewTLSTransport_Errors(t *testing.T) {
	_, err := NewTLSTransport([]string{filepath.Join(t.TempDir(), "missing.pem")})
	require.ErrorContains(t, err, "could not read cert")

	badCert := filepath.Join(t.TempDir(), "bad.pem")
	require.NoError(t, os.WriteFile(badCert, []byte("not-a-pem-cert"), 0o600))
	_, err = NewTLSTransport([]string{badCert})
	require.ErrorContains(t, err, "invalid cert")
}
