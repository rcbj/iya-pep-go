// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

package pep

import (
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

var tlsNext atomic.Uint64

func TestARealTrustAnchorIsTakenAndTwoAreToo(t *testing.T) {
	root := readPEM(t, "testdata/isrg-root-x1.pem")
	other := readPEM(t, "testdata/isrg-root-x2.pem")
	if _, err := Create(tlsConfig(t, root)); err != nil {
		t.Fatal("one anchor", err)
	}
	if _, err := Create(tlsConfig(t, root+"\n"+other)); err != nil {
		t.Fatal("two anchors", err)
	}
	if _, err := Create(tlsConfig(t, root+"\n"+root)); err != nil {
		t.Fatal("repeated", err)
	}
	if _, err := Create(tlsConfig(t, "")); err != nil {
		t.Fatal("empty", err)
	}
}

func TestWhatIsNotACertificateIsRefusedBeforeAnythingIsDialled(t *testing.T) {
	_, err := Create(tlsConfig(t, "not a certificate"))
	pe := asPep(err)
	if pe == nil || !strings.Contains(pe.Error(), "tlsCa") {
		t.Fatal(err)
	}
	broken := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	_, err = Create(tlsConfig(t, broken))
	pe = asPep(err)
	if pe == nil || !strings.Contains(pe.Error(), "tlsCa") {
		t.Fatal(err)
	}
}

func TestOneGoodAndOneBrokenCertificateIsRefused(t *testing.T) {
	root := readPEM(t, "testdata/isrg-root-x1.pem")
	broken := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
	for _, ca := range []string{root + "\n" + broken, broken + "\n" + root} {
		_, err := Create(tlsConfig(t, ca))
		pe := asPep(err)
		if pe == nil || !strings.Contains(pe.Error(), "tlsCa") {
			t.Fatal("a broken block beside a good one was accepted:", err)
		}
	}
}

func tlsConfig(t *testing.T, ca string) *PepConfig {
	t.Helper()
	tag := "tls-" + itoa(int64(tlsNext.Add(1)))
	cfg := NewPepConfig("pep-tls", ModeCentral, keyFile(t, tag), "https://pdp.invalid", "app")
	cfg.TLSCA = ca
	return cfg
}

func readPEM(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
