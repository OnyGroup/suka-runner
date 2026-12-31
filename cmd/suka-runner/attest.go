package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type ReceiptAttestation struct {
	Alg       string `json:"alg"`
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

func resolvedPathAllowMissing(path string) (string, error) {
	abs, e := filepath.Abs(path)
	if e != nil {
		return "", e
	}
	cur := abs
	var suffix []string
	for {
		if _, e := os.Lstat(cur); e == nil {
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", errors.New("could not resolve path")
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
	}
	base, e := filepath.EvalSymlinks(cur)
	if e != nil {
		return "", e
	}
	return filepath.Join(append([]string{base}, suffix...)...), nil
}

func ensureOutsideWorktree(path, worktreeRoot string) error {
	resolvedPath, e := resolvedPathAllowMissing(path)
	if e != nil {
		return errors.New("could not resolve path for worktree containment check")
	}
	resolvedRoot, e := filepath.EvalSymlinks(worktreeRoot)
	if e != nil {
		return errors.New("could not resolve worktree root")
	}
	rel, e := filepath.Rel(resolvedRoot, resolvedPath)
	if e != nil {
		return errors.New("could not verify path outside worktree")
	}
	if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return errors.New("path must live outside the validated worktree")
	}
	return nil
}

func trustedSecretFile(path, worktreeRoot, label string, requireNoGroupOther bool) (string, error) {
	abs, e := filepath.Abs(path)
	if e != nil {
		return "", e
	}
	resolved, e := filepath.EvalSymlinks(abs)
	if e != nil {
		return "", fmt.Errorf("%s does not exist or cannot be resolved", label)
	}
	st, e := os.Stat(resolved)
	if e != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s must be a regular file", label)
	}
	if requireNoGroupOther && st.Mode().Perm()&077 != 0 {
		return "", fmt.Errorf("%s must not be accessible by group or others", label)
	}
	if worktreeRoot != "" {
		if e := ensureOutsideWorktree(resolved, worktreeRoot); e != nil {
			return "", fmt.Errorf("%s: %w", label, e)
		}
	}
	return resolved, nil
}

func loadSigningKey(path, worktreeRoot string) (ed25519.PrivateKey, error) {
	resolved, e := trustedSecretFile(path, worktreeRoot, "signing key file", true)
	if e != nil {
		return nil, e
	}
	data, e := os.ReadFile(resolved)
	if e != nil {
		return nil, errors.New("cannot read signing key file")
	}
	if len(data) > 64<<10 {
		return nil, errors.New("signing key file too large")
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("signing key is not valid PEM")
	}
	k, e := x509.ParsePKCS8PrivateKey(block.Bytes)
	if e != nil {
		return nil, errors.New("signing key must be an Ed25519 PKCS#8 private key")
	}
	key, ok := k.(ed25519.PrivateKey)
	if !ok || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signing key must be an Ed25519 private key")
	}
	return key, nil
}

func loadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	st, e := os.Stat(path)
	if e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("public key file must be a regular file")
	}
	data, e := os.ReadFile(path)
	if e != nil {
		return nil, errors.New("cannot read public key file")
	}
	if len(data) > 64<<10 {
		return nil, errors.New("public key file too large")
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("public key is not valid PEM")
	}
	k, e := x509.ParsePKIXPublicKey(block.Bytes)
	if e != nil {
		return nil, errors.New("public key must be a PKIX Ed25519 public key")
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("public key must be Ed25519")
	}
	return pub, nil
}

func signReceipt(r LocalReceipt, key ed25519.PrivateKey) (*ReceiptAttestation, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid signing key")
	}
	pub, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("invalid signing key")
	}
	sig := ed25519.Sign(key, []byte(r.Digest))
	return &ReceiptAttestation{
		Alg:       "ed25519",
		KeyID:     sha256Hex(pub),
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

func verifyReceiptAttestation(r LocalReceipt) error {
	if r.Attestation == nil {
		return errors.New("receipt has no cryptographic attestation")
	}
	a := r.Attestation
	if a.Alg != "ed25519" {
		return errors.New("unsupported receipt attestation algorithm")
	}
	pub, e := base64.StdEncoding.DecodeString(a.PublicKey)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid receipt attestation public key")
	}
	sig, e := base64.StdEncoding.DecodeString(a.Signature)
	if e != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid receipt attestation signature encoding")
	}
	if a.KeyID != sha256Hex(pub) {
		return errors.New("receipt attestation key id mismatch")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), []byte(r.Digest), sig) {
		return errors.New("receipt attestation signature invalid")
	}
	return nil
}

func verifyAttestationAgainstPublicKey(r LocalReceipt, expected ed25519.PublicKey) error {
	if e := verifyReceiptAttestation(r); e != nil {
		return e
	}
	pub, e := base64.StdEncoding.DecodeString(r.Attestation.PublicKey)
	if e != nil || !bytes.Equal(pub, expected) {
		return errors.New("receipt attestation key does not match the trusted public key")
	}
	return nil
}

func runProfileDigestCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("profile-digest", flag.ContinueOnError)
	fs.SetOutput(stderr)
	profileFile := fs.String("profile-file", "", "path to a declarative execution profile outside worktrees")
	profileName := fs.String("profile", "review", "profile name")
	if e := fs.Parse(args); e != nil {
		return 2
	}
	if fs.NArg() != 0 || *profileFile == "" {
		fmt.Fprintln(stderr, "suka-runner profile-digest: --profile-file is required")
		return 2
	}
	resolved, e := filepath.EvalSymlinks(*profileFile)
	if e != nil {
		fmt.Fprintln(stderr, "suka-runner profile-digest: execution profile does not exist or cannot be resolved")
		return 1
	}
	st, e := os.Stat(resolved)
	if e != nil || !st.Mode().IsRegular() {
		fmt.Fprintln(stderr, "suka-runner profile-digest: execution profile must be a regular file")
		return 1
	}
	if st.Mode().Perm()&022 != 0 {
		fmt.Fprintln(stderr, "suka-runner profile-digest: execution profile must not be writable by group or others")
		return 1
	}
	_, _, profileDigest, e := loadLocalProfile(resolved, *profileName, "")
	if e != nil {
		fmt.Fprintf(stderr, "suka-runner profile-digest: %v\n", e)
		return 1
	}
	fmt.Fprintln(stdout, profileDigest)
	return 0
}
