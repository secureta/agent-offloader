package crypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestEncryptDecryptRoundTrip(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	plaintext := []byte(`{"access_token":"short-lived-token-123"}`)
	aad := []byte("session-abc123")

	env, err := Encrypt(kp.PublicKeyBase64(), plaintext, aad)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	decrypted, err := kp.Decrypt(env, aad)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("plaintext mismatch: got %q, want %q", decrypted, plaintext)
	}
}

func TestDecryptRejectsWrongAAD(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair: %v", err)
	}

	env, err := Encrypt(kp.PublicKeyBase64(), []byte("secret"), []byte("session-1"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if _, err := kp.Decrypt(env, []byte("session-2")); err == nil {
		t.Fatal("expected decryption failure with mismatched AAD, got nil")
	}
}

func TestDecryptRejectsWrongKey(t *testing.T) {
	kp1, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 1: %v", err)
	}
	kp2, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair 2: %v", err)
	}

	env, err := Encrypt(kp1.PublicKeyBase64(), []byte("secret"), []byte("session-1"))
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	if _, err := kp2.Decrypt(env, []byte("session-1")); err == nil {
		t.Fatal("expected decryption failure with wrong private key, got nil")
	}
}

func TestZeroBytesAndSecureRemoveFile(t *testing.T) {
	buf := []byte("top-secret-token")
	ZeroBytes(buf)
	for i, b := range buf {
		if b != 0 {
			t.Fatalf("byte %d not zeroed: %d", i, b)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "auth.json")
	if err := os.WriteFile(path, []byte(`{"token":"abc"}`), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := SecureRemoveFile(path); err != nil {
		t.Fatalf("SecureRemoveFile: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected file to be removed, stat err: %v", err)
	}
}
