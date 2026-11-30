// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"math/big"
)

const minRSABits = 2048

// SigningKey is the PEP's own key. It signs the self-assertion and every
// DPoP proof.
type SigningKey struct {
	alg        string
	jwk        *Object
	thumbprint string
	ec         *ecdsa.PrivateKey
	rsa        *rsa.PrivateKey
}

// FromPEM reads an EC P-256 or RSA private key. RSA must be at least 2048 bits.
func FromPEM(pemText string) (*SigningKey, error) {
	rest := []byte(pemText)
	var key any
	var err error
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		default:
			continue
		}
		if err == nil && key != nil {
			break
		}
		key = nil
	}
	if key == nil {
		return nil, neitherKey()
	}
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, neitherKey()
		}
		return ecKey(k), nil
	case *rsa.PrivateKey:
		bits := k.Size() * 8
		if bits < minRSABits {
			return nil, NewPepException("config", "the assertion key is RSA of "+itoa(int64(bits))+" bits; at least 2048 are required")
		}
		return rsaKey(k), nil
	default:
		return nil, neitherKey()
	}
}

// Alg is ES256 or RS256.
func (k *SigningKey) Alg() string {
	if k == nil {
		return ""
	}
	return k.alg
}

// JWK is the public key in the order a JWS header carries it.
func (k *SigningKey) JWK() *Object {
	if k == nil || k.jwk == nil {
		return NewObject()
	}
	return k.jwk.Copy()
}

// Thumbprint is the RFC 7638 thumbprint.
func (k *SigningKey) Thumbprint() string {
	if k == nil {
		return ""
	}
	return k.thumbprint
}

// JWS signs header and claims as a compact JWS. alg is this key's algorithm.
// An EC signature is raw R || S, 32 bytes each.
func (k *SigningKey) JWS(header, claims *Object) (string, error) {
	if k == nil {
		return "", neitherKey()
	}
	signed := NewObject()
	if header != nil {
		for _, key := range header.Keys {
			signed.Set(key, header.Vals[key].Copy())
		}
	}
	signed.Set("alg", StringNode(k.alg))
	payload := claims
	if payload == nil {
		payload = NewObject()
	}
	head, err := Dump(ObjectNode(signed))
	if err != nil {
		head = ""
	}
	body, err := Dump(ObjectNode(payload))
	if err != nil {
		body = ""
	}
	signingInput := b64url([]byte(head)) + "." + b64url([]byte(body))
	sum := sha256.Sum256([]byte(signingInput))
	var sig []byte
	if k.alg == "ES256" {
		r, s, err := ecdsa.Sign(rand.Reader, k.ec, sum[:])
		if err != nil {
			return "", NewPepException("config", "the assertion key could not sign: "+err.Error())
		}
		sig = append(fixedInt(r, 32), fixedInt(s, 32)...)
	} else {
		sig, err = rsa.SignPKCS1v15(rand.Reader, k.rsa, crypto.SHA256, sum[:])
		if err != nil {
			return "", NewPepException("config", "the assertion key could not sign: "+err.Error())
		}
	}
	return signingInput + "." + b64url(sig), nil
}

// JWKThumbprint is the RFC 7638 thumbprint of a public JWK, or false when
// the key type is not EC, RSA, or OKP with the members the thumbprint needs.
func JWKThumbprint(jwk *Object) (string, bool) {
	if jwk == nil {
		return "", false
	}
	kty, ok := jwk.Get("kty")
	if !ok || !kty.IsText() {
		return "", false
	}
	var canonical string
	switch kty.Str {
	case "EC":
		crv, x, y := textMember(jwk, "crv"), textMember(jwk, "x"), textMember(jwk, "y")
		if crv == "" || x == "" || y == "" {
			return "", false
		}
		canonical = `{"crv":"` + crv + `","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	case "RSA":
		e, n := textMember(jwk, "e"), textMember(jwk, "n")
		if e == "" || n == "" {
			return "", false
		}
		canonical = `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`
	case "OKP":
		crv, x := textMember(jwk, "crv"), textMember(jwk, "x")
		if crv == "" || x == "" {
			return "", false
		}
		canonical = `{"crv":"` + crv + `","kty":"OKP","x":"` + x + `"}`
	default:
		return "", false
	}
	sum := sha256.Sum256([]byte(canonical))
	return b64url(sum[:]), true
}

// PEMThumbprint is the thumbprint of a PEM private key, or false when the
// PEM is not a key this package accepts.
func PEMThumbprint(pemText string) (string, bool) {
	key, err := FromPEM(pemText)
	if err != nil {
		return "", false
	}
	return key.Thumbprint(), true
}

// RandomID is 16 random bytes, hex encoded.
func RandomID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	const hexdigits = "0123456789abcdef"
	out := make([]byte, 32)
	for i, b := range buf {
		out[i*2] = hexdigits[b>>4]
		out[i*2+1] = hexdigits[b&0x0f]
	}
	return string(out)
}

func textMember(o *Object, key string) string {
	v, ok := o.Get(key)
	if !ok || !v.IsText() {
		return ""
	}
	return v.Str
}

func neitherKey() *PepException {
	return NewPepException("config", "the assertion key is neither an EC P-256 nor an RSA private key in PEM")
}

func ecKey(key *ecdsa.PrivateKey) *SigningKey {
	x := b64url(fixedInt(key.X, 32))
	y := b64url(fixedInt(key.Y, 32))
	canonical := `{"crv":"P-256","kty":"EC","x":"` + x + `","y":"` + y + `"}`
	jwk := NewObject()
	jwk.Set("kty", StringNode("EC"))
	jwk.Set("crv", StringNode("P-256"))
	jwk.Set("x", StringNode(x))
	jwk.Set("y", StringNode(y))
	sum := sha256.Sum256([]byte(canonical))
	return &SigningKey{alg: "ES256", jwk: jwk, thumbprint: b64url(sum[:]), ec: key}
}

func rsaKey(key *rsa.PrivateKey) *SigningKey {
	n := b64url(unsigned(key.N))
	e := b64url(unsigned(big.NewInt(int64(key.E))))
	canonical := `{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`
	jwk := NewObject()
	jwk.Set("kty", StringNode("RSA"))
	jwk.Set("n", StringNode(n))
	jwk.Set("e", StringNode(e))
	sum := sha256.Sum256([]byte(canonical))
	return &SigningKey{alg: "RS256", jwk: jwk, thumbprint: b64url(sum[:]), rsa: key}
}

func fixedInt(value *big.Int, size int) []byte {
	if value == nil {
		return make([]byte, size)
	}
	raw := value.Bytes()
	if len(raw) >= size {
		return raw[len(raw)-size:]
	}
	out := make([]byte, size)
	copy(out[size-len(raw):], raw)
	return out
}

func unsigned(value *big.Int) []byte {
	if value == nil || value.Sign() == 0 {
		return []byte{0}
	}
	return value.Bytes()
}

func b64url(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func b64urlDecode(text string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(text)
}
