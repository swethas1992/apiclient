// Copyright 2024 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
)

// DefaultHybridCurvePreferences returns the default TLS key exchange curves
// for Veraison clients: RFC 10024 hybrid post-quantum groups (ML-KEM hybrids)
// enabled alongside classical ECDHE fallback groups for interoperability with
// legacy servers. In Go 1.27+, crypto/tls always prefers enabled hybrid groups
// over classical groups.
func DefaultHybridCurvePreferences() []tls.CurveID {
	return []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
		tls.SecP256r1MLKEM768,
		tls.CurveP384,
	}
}

// NewDefaultTLSConfig returns a client tls.Config configured to prefer
// RFC 10024 hybrid post-quantum key exchange while allowing classical fallback
// for interoperability.
func NewDefaultTLSConfig(rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{
		RootCAs:          rootCAs,
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: DefaultHybridCurvePreferences(),
	}
}

// NewTLSTransport returns a pointer to a new http.Transport with TLS config
// initialized with system certs, any specified certPaths, and hybrid
// post-quantum key exchange preferred with classical fallback.
func NewTLSTransport(certPaths []string) (*http.Transport, error) {
	certPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}

	for _, certPath := range certPaths {
		var rawCert []byte
		rawCert, err = os.ReadFile(certPath) // nolint: gosec
		if err != nil {
			return nil, fmt.Errorf("could not read cert: %w", err)
		}

		if ok := certPool.AppendCertsFromPEM(rawCert); !ok {
			return nil, fmt.Errorf("invalid cert in %s", certPath)
		}
	}

	return &http.Transport{
		TLSClientConfig: NewDefaultTLSConfig(certPool),
	}, nil
}
