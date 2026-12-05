// Package csr handles local CSR and private key generation.
// Private keys are generated in-process and never transmitted to the API.
package csr

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"net"
	"strings"
)

// Supported key types.
const (
	KeyTypeRSA2048   = "rsa-2048"
	KeyTypeRSA3072   = "rsa-3072"
	KeyTypeRSA4096   = "rsa-4096"
	KeyTypeECDSAP256 = "ecdsa-p256"
	KeyTypeECDSAP384 = "ecdsa-p384"
)

// DefaultKeyType is the key type used when none is given. P-384 is one of
// the two curves (with P-521) that the NSA's December 2026 post-quantum
// advisory lists for ECDSA, so it is the default as a precaution.
const DefaultKeyType = KeyTypeECDSAP384

// KeyTypes lists the supported key types in the order they are shown in help
// text and error messages.
var KeyTypes = []string{KeyTypeECDSAP384, KeyTypeECDSAP256, KeyTypeRSA2048, KeyTypeRSA3072, KeyTypeRSA4096}

// ValidKeyType reports whether keyType is one Generate supports.
func ValidKeyType(keyType string) bool {
	for _, k := range KeyTypes {
		if k == keyType {
			return true
		}
	}
	return false
}

// UnsupportedKeyTypeError is the error for a key type Generate does not support.
func UnsupportedKeyTypeError(keyType string) error {
	return fmt.Errorf("unsupported key type %q: use %s", keyType, strings.Join(KeyTypes, ", "))
}

// Subject holds the CSR subject fields.
type Subject struct {
	CommonName         string
	Organization       string
	OrganizationalUnit string
	Locality           string
	State              string
	Country            string
}

// Result holds the generated CSR and private key.
type Result struct {
	CSRPem        []byte // PEM-encoded CERTIFICATE REQUEST
	PrivateKeyPem []byte // PEM-encoded PKCS#8 PRIVATE KEY
	KeyType       string // "RSA" or "ECDSA"
	KeySize       int    // 2048, 3072, 4096, 256, or 384
}

// Generate creates a private key and CSR for the given key type, subject, and SANs.
// The CN is automatically added to DNSNames. IP SANs are detected and placed in IPAddresses.
// The private key is encoded as PKCS#8 PEM.
func Generate(keyType string, subject Subject, sans []string) (*Result, error) {
	var (
		privKey    any
		resultType string
		resultSize int
	)

	switch keyType {
	case KeyTypeRSA2048:
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return nil, fmt.Errorf("generate RSA-2048 key: %w", err)
		}
		privKey, resultType, resultSize = k, "RSA", 2048
	case KeyTypeRSA3072:
		k, err := rsa.GenerateKey(rand.Reader, 3072)
		if err != nil {
			return nil, fmt.Errorf("generate RSA-3072 key: %w", err)
		}
		privKey, resultType, resultSize = k, "RSA", 3072
	case KeyTypeRSA4096:
		k, err := rsa.GenerateKey(rand.Reader, 4096)
		if err != nil {
			return nil, fmt.Errorf("generate RSA-4096 key: %w", err)
		}
		privKey, resultType, resultSize = k, "RSA", 4096
	case KeyTypeECDSAP256:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ECDSA P-256 key: %w", err)
		}
		privKey, resultType, resultSize = k, "ECDSA", 256
	case KeyTypeECDSAP384:
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("generate ECDSA P-384 key: %w", err)
		}
		privKey, resultType, resultSize = k, "ECDSA", 384
	default:
		return nil, UnsupportedKeyTypeError(keyType)
	}

	pkixSubject := pkix.Name{CommonName: subject.CommonName}
	if subject.Organization != "" {
		pkixSubject.Organization = []string{subject.Organization}
	}
	if subject.OrganizationalUnit != "" {
		pkixSubject.OrganizationalUnit = []string{subject.OrganizationalUnit}
	}
	if subject.Locality != "" {
		pkixSubject.Locality = []string{subject.Locality}
	}
	if subject.State != "" {
		pkixSubject.Province = []string{subject.State}
	}
	if subject.Country != "" {
		pkixSubject.Country = []string{subject.Country}
	}

	// CN is always included in SANs; dedup across CN + extra SANs.
	var dnsNames []string
	var ipAddresses []net.IP
	seen := map[string]bool{}
	for _, san := range append([]string{subject.CommonName}, sans...) {
		if san == "" || seen[san] {
			continue
		}
		seen[san] = true
		if ip := net.ParseIP(san); ip != nil {
			ipAddresses = append(ipAddresses, ip)
		} else {
			dnsNames = append(dnsNames, san)
		}
	}

	template := &x509.CertificateRequest{
		Subject:     pkixSubject,
		DNSNames:    dnsNames,
		IPAddresses: ipAddresses,
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, privKey)
	if err != nil {
		return nil, fmt.Errorf("create CSR: %w", err)
	}
	csrPem := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})

	privKeyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("marshal private key: %w", err)
	}
	privKeyPem := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privKeyDER})

	return &Result{
		CSRPem:        csrPem,
		PrivateKeyPem: privKeyPem,
		KeyType:       resultType,
		KeySize:       resultSize,
	}, nil
}
