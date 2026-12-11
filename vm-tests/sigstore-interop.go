// Independent bundle verifier for the private VM tests. It uses upstream
// sigstore-go, not laut's parser, PAE, signature, checkpoint, or Merkle code.
// Supports Ed25519ph (Nix `name:base64` or SPKI PEM) and ECDSA P-384
// (`[name:]ecdsa-p384:base64-spki` or SPKI PEM).
package main

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
)

func loadPublicKey(path string) (crypto.PublicKey, signature.Verifier, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	text := strings.TrimSpace(string(raw))
	var pub crypto.PublicKey
	if strings.HasPrefix(text, "-----BEGIN ") {
		block, _ := pem.Decode([]byte(text))
		if block == nil {
			return nil, nil, fmt.Errorf("invalid PEM public key")
		}
		pub, err = x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, nil, err
		}
	} else {
		parts := strings.Split(text, ":")
		switch {
		case len(parts) == 3 && parts[1] == "ecdsa-p384":
			der, err := base64.StdEncoding.DecodeString(parts[2])
			if err != nil {
				return nil, nil, err
			}
			pub, err = x509.ParsePKIXPublicKey(der)
			if err != nil {
				return nil, nil, err
			}
		case len(parts) == 2 && parts[0] == "ecdsa-p384":
			der, err := base64.StdEncoding.DecodeString(parts[1])
			if err != nil {
				return nil, nil, err
			}
			pub, err = x509.ParsePKIXPublicKey(der)
			if err != nil {
				return nil, nil, err
			}
		case len(parts) == 2:
			key, err := base64.StdEncoding.DecodeString(parts[1])
			if err != nil {
				return nil, nil, err
			}
			if len(key) != ed25519.PublicKeySize {
				return nil, nil, fmt.Errorf("invalid Ed25519 public key length")
			}
			pub = ed25519.PublicKey(key)
		default:
			return nil, nil, fmt.Errorf("unsupported public key format")
		}
	}

	switch k := pub.(type) {
	case ed25519.PublicKey:
		sv, err := signature.LoadVerifierWithOpts(k, options.WithED25519ph())
		return k, sv, err
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P384() {
			return nil, nil, fmt.Errorf("unexpected ECDSA curve: %v", k.Curve)
		}
		sv, err := signature.LoadVerifier(k, crypto.SHA384)
		return k, sv, err
	default:
		return nil, nil, fmt.Errorf("unsupported public key type %T", pub)
	}
}

func run() error {
	if len(os.Args) != 5 {
		return fmt.Errorf("usage: laut-interop ROOT BUNDLES PUBLIC-KEY direct|logged")
	}
	trusted, err := root.NewTrustedRootFromPath(os.Args[1])
	if err != nil {
		return err
	}
	pk, sv, err := loadPublicKey(os.Args[3])
	if err != nil {
		return err
	}
	hint, err := dsse.SHA256KeyID(pk)
	if err != nil {
		return err
	}
	material := root.NewTrustedPublicKeyMaterialFromMapping(map[string]*root.ExpiringKey{
		hint: root.NewExpiringKey(sv, time.Time{}, time.Time{}),
	})
	opts := []verify.VerifierOption{verify.WithNoObserverTimestamps()}
	switch os.Args[4] {
	case "logged":
		opts = append(opts, verify.WithTransparencyLog(1))
	case "direct":
	default:
		return fmt.Errorf("unknown mode")
	}
	verifier, err := verify.NewVerifier(root.TrustedMaterialCollection{trusted, material}, opts...)
	if err != nil {
		return err
	}
	file, err := os.Open(os.Args[2])
	if err != nil {
		return err
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	lines.Buffer(make([]byte, 4096), 64<<20)
	count := 0
	for lines.Scan() {
		if len(strings.TrimSpace(lines.Text())) == 0 {
			continue
		}
		b := new(bundle.Bundle)
		if err := b.UnmarshalJSON(lines.Bytes()); err != nil {
			return err
		}
		// Laut discovers outputs from an input hash, rather than matching an
		// already-known artifact. This oracle checks the envelope and evidence;
		// the Rust orchestrator separately enforces the input/output profile.
		if _, err := verifier.Verify(b, verify.NewPolicy(verify.WithoutArtifactUnsafe(), verify.WithKey())); err != nil {
			return err
		}
		count++
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if count == 0 {
		return fmt.Errorf("no bundles")
	}
	fmt.Printf("independently verified %d bundles\n", count)
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
