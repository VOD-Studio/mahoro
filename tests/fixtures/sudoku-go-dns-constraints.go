// Produce signed certificate vectors and the pinned Go X.509 decisions.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net"
	"time"
)

const rawName = "edge%.fixture.test"

var now = time.Unix(1800000000, 0).UTC()

type constraints struct {
	permitted, excluded []string
	ip                  string
}

type vector struct {
	label        string
	root, issuer constraints
	dns          []string
	ip           string
	badSignature bool
	expired      bool
	wrongEku     bool
	want         bool
}

func main() {
	fmt.Println("# Go 1.27.4. Label, accepted, trust anchor, intermediate, end-entity. Certificates are base64 DER.")
	for i, v := range []vector{
		{label: "permitted-subdomain", root: constraints{permitted: []string{".fixture.test"}}, want: true},
		{label: "permitted-case-insensitive", root: constraints{permitted: []string{".FiXtUrE.TeSt"}}, dns: []string{"EDGE%.FIXTURE.TEST"}, want: true},
		{label: "permitted-outside", root: constraints{permitted: []string{".different.test"}}},
		{label: "permitted-label-boundary", root: constraints{permitted: []string{"e%.fixture.test"}}},
		{label: "permitted-punctuation-exact", root: constraints{permitted: []string{"edge%.fixture.test"}}, want: true},
		{label: "permitted-leading-dot-requires-prefix", root: constraints{permitted: []string{".edge%.fixture.test"}}},
		{label: "permitted-one-of-two", root: constraints{permitted: []string{".different.test", ".fixture.test"}}, want: true},
		{label: "permitted-empty-constraint", root: constraints{permitted: []string{""}}, want: true},
		{label: "excluded-subdomain", root: constraints{excluded: []string{".fixture.test"}}},
		{label: "excluded-outside", root: constraints{excluded: []string{".different.test"}}, want: true},
		{label: "excluded-punctuation-exact", root: constraints{excluded: []string{"EDGE%.FIXTURE.TEST"}}},
		{label: "excluded-leading-dot-allows-exact", root: constraints{excluded: []string{".edge%.fixture.test"}}, want: true},
		{label: "excluded-empty-constraint", root: constraints{excluded: []string{""}}},
		{label: "excluded-wins", root: constraints{permitted: []string{"fixture.test"}, excluded: []string{rawName}}},
		{label: "other-sans-checked", root: constraints{permitted: []string{".fixture.test"}}, dns: []string{rawName, "outside.test"}},
		{label: "malformed-san", root: constraints{permitted: []string{".fixture.test"}}, dns: []string{rawName, "extra..fixture.test"}},
		{label: "absolute-san", root: constraints{permitted: []string{".fixture.test"}}, dns: []string{rawName, "extra.fixture.test."}},
		{label: "wildcard-intersects-excluded", root: constraints{excluded: []string{"blocked.fixture.test"}}, dns: []string{rawName, "*.fixture.test"}},
		{label: "wildcard-cannot-reach-excluded-grandchild", root: constraints{excluded: []string{".blocked.fixture.test"}}, dns: []string{rawName, "*.fixture.test"}, want: true},
		{label: "wildcard-does-not-fit-permitted-name", root: constraints{permitted: []string{rawName}}, dns: []string{rawName, "*.fixture.test"}},
		{label: "constraint-in-intermediate", issuer: constraints{permitted: []string{".fixture.test"}}, want: true},
		{label: "intermediate-permission-with-root-exclusion", root: constraints{excluded: []string{rawName}}, issuer: constraints{permitted: []string{".fixture.test"}}},
		{label: "ip-constraint-still-enforced", root: constraints{permitted: []string{".fixture.test"}, ip: "192.0.2.0/24"}, ip: "203.0.113.2"},
		{label: "ip-constraint-allows-network", root: constraints{permitted: []string{".fixture.test"}, ip: "192.0.2.0/24"}, ip: "192.0.2.3", want: true},
		{label: "expired-leaf", root: constraints{permitted: []string{".fixture.test"}}, expired: true},
		{label: "wrong-extended-key-usage", root: constraints{permitted: []string{".fixture.test"}}, wrongEku: true},
		{label: "bad-signature", root: constraints{permitted: []string{".fixture.test"}}, badSignature: true},
	} {
		run(int64(i+1), v)
	}
}

func run(serial int64, v vector) {
	rootKey := key(v.label + "-root")
	rootTemplate := ca(serial*3, "Constraint fixture root", v.root)
	root := sign(rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	rootCert := parse(root)
	issuer, issuerKey := rootCert, rootKey
	intermediates := x509.NewCertPool()
	var intermediate []byte
	if len(v.issuer.permitted) > 0 || len(v.issuer.excluded) > 0 {
		issuerKey = key(v.label + "-intermediate")
		intermediate = sign(ca(serial*3+1, "Constraint fixture intermediate", v.issuer), rootCert, issuerKey.Public(), rootKey)
		issuer = parse(intermediate)
		intermediates.AddCert(issuer)
	}

	leafTemplate := certificate(serial*3+2, "Constraint fixture server")
	leafTemplate.DNSNames = v.dns
	if leafTemplate.DNSNames == nil {
		leafTemplate.DNSNames = []string{rawName}
	}
	if v.ip != "" {
		leafTemplate.IPAddresses = []net.IP{net.ParseIP(v.ip)}
	}
	leafTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	if v.wrongEku {
		leafTemplate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	if v.expired {
		leafTemplate.NotAfter = now.Add(-time.Second)
	}
	leaf := sign(leafTemplate, issuer, key(v.label+"-server").Public(), issuerKey)
	if v.badSignature {
		leaf[len(leaf)-1] ^= 1
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	_, err := parse(leaf).Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: intermediates, CurrentTime: now, DNSName: rawName,
	})
	if (err == nil) != v.want {
		panic(fmt.Sprintf("%s: want accepted=%v, verify returned %v", v.label, v.want, err))
	}
	base64 := base64.StdEncoding
	fmt.Printf("%s\t%t\t%s\t%s\t%s\n", v.label, v.want,
		base64.EncodeToString(root), base64.EncodeToString(intermediate), base64.EncodeToString(leaf))
}

func certificate(serial int64, name string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
	}
}

func ca(serial int64, name string, c constraints) *x509.Certificate {
	cert := certificate(serial, name)
	cert.IsCA = true
	cert.BasicConstraintsValid = true
	cert.KeyUsage = x509.KeyUsageCertSign
	cert.PermittedDNSDomainsCritical = true
	cert.PermittedDNSDomains, cert.ExcludedDNSDomains = c.permitted, c.excluded
	if c.ip != "" {
		_, network, err := net.ParseCIDR(c.ip)
		if err != nil {
			panic(err)
		}
		cert.PermittedIPRanges = []*net.IPNet{network}
	}
	return cert
}

func key(label string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("Mahoro DNS name constraints fixture " + label))
	return ed25519.NewKeyFromSeed(seed[:])
}

func sign(template, parent *x509.Certificate, public, signing any) []byte {
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signing)
	if err != nil {
		panic(err)
	}
	return der
}

func parse(der []byte) *x509.Certificate {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return cert
}
