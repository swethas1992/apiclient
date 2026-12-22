// Copyright 2024-2026 Contributors to the Veraison project.
// SPDX-License-Identifier: Apache-2.0
package auth

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
)

// DefaultHybridCurvePreferences returns the default TLS key exchange curves
// for Veraison clients: RFC 10024 hybrid post-quantum groups (ML-KEM hybrids)
// enabled alongside CurveP384 classical fallback for interoperability with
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

// ParseCurveID parses a TLS key exchange group name (Go crypto/tls or IANA
// NamedGroup style, case-insensitive) into a tls.CurveID.
func ParseCurveID(name string) (tls.CurveID, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "secp384r1mlkem1024":
		return tls.SecP384r1MLKEM1024, nil
	case "x25519mlkem768":
		return tls.X25519MLKEM768, nil
	case "secp256r1mlkem768":
		return tls.SecP256r1MLKEM768, nil
	case "mlkem1024":
		return tls.MLKEM1024, nil
	case "curvep384", "secp384r1", "p-384", "p384":
		return tls.CurveP384, nil
	case "curvep521", "secp521r1", "p-521", "p521":
		return tls.CurveP521, nil
	case "curvep256", "secp256r1", "p-256", "p256":
		return tls.CurveP256, nil
	case "x25519":
		return tls.X25519, nil
	default:
		return 0, fmt.Errorf(
			"unsupported TLS curve %q (supported: SecP384r1MLKEM1024, X25519MLKEM768, "+
				"SecP256r1MLKEM768, MLKEM1024, CurveP384, CurveP521, CurveP256, X25519)",
			name,
		)
	}
}

// ParseCurvePreferences parses a slice of TLS key exchange group names into
// deduplicated tls.CurveID values while preserving order. An empty input
// returns nil, nil.
func ParseCurvePreferences(names []string) ([]tls.CurveID, error) {
	if len(names) == 0 {
		return nil, nil
	}

	curves := make([]tls.CurveID, 0, len(names))
	for _, name := range names {
		id, err := ParseCurveID(name)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(curves, id) {
			curves = append(curves, id)
		}
	}

	return curves, nil
}

func hasClassicalCurve(curves []tls.CurveID) bool {
	for _, c := range curves {
		switch c {
		case tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519:
			return true
		}
	}
	return false
}

// NewTLSConfig returns a client tls.Config using the provided CurvePreferences.
// When curves is empty, DefaultHybridCurvePreferences() is used. When curves
// contains only TLS 1.3 post-quantum or hybrid groups, MinVersion is set to
// tls.VersionTLS13; otherwise MinVersion is tls.VersionTLS12 for classical
// fallback interoperability.
func NewTLSConfig(rootCAs *x509.CertPool, curves []tls.CurveID) *tls.Config {
	var prefs []tls.CurveID
	if len(curves) == 0 {
		prefs = DefaultHybridCurvePreferences()
	} else {
		prefs = append([]tls.CurveID(nil), curves...)
	}

	minVersion := uint16(tls.VersionTLS13)
	if hasClassicalCurve(prefs) {
		minVersion = tls.VersionTLS12
	}

	return &tls.Config{
		RootCAs:          rootCAs,
		MinVersion:       minVersion,
		CurvePreferences: prefs,
	}
}

// NewDefaultTLSConfig returns a client tls.Config configured to prefer
// RFC 10024 hybrid post-quantum key exchange while allowing classical fallback
// for interoperability.
func NewDefaultTLSConfig(rootCAs *x509.CertPool) *tls.Config {
	return NewTLSConfig(rootCAs, nil)
}

// NewTLSTransportWithCurves returns a pointer to a new http.Transport with TLS
// config initialized with system certs, any specified certPaths, and the
// provided curve preferences (defaulting to DefaultHybridCurvePreferences when
// curves is empty).
func NewTLSTransportWithCurves(certPaths []string, curves []tls.CurveID) (*http.Transport, error) {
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
		TLSClientConfig: NewTLSConfig(certPool, curves),
	}, nil
}

// NewTLSTransport returns a pointer to a new http.Transport with TLS config
// initialized with system certs, any specified certPaths, and hybrid
// post-quantum key exchange preferred with classical fallback.
func NewTLSTransport(certPaths []string) (*http.Transport, error) {
	return NewTLSTransportWithCurves(certPaths, nil)
}
