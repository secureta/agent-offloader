package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
)

const domainSeparator = "agent-offloader-e2e-x25519-aes256gcm-v1"

// SealedEnvelope holds an E2E-encrypted payload bound to a recipient's
// ephemeral X25519 public key. The Control Plane relays this verbatim and
// cannot decrypt it.
type SealedEnvelope struct {
	EphemeralPubKey string `json:"ephemeral_pub_key"`
	Nonce           string `json:"nonce"`
	Ciphertext      string `json:"ciphertext"`
}

// KeyPair is an ephemeral X25519 key pair generated inside an Agent Pod.
type KeyPair struct {
	priv *ecdh.PrivateKey
	pub  *ecdh.PublicKey
}

// GenerateKeyPair creates a fresh ephemeral X25519 key pair in memory.
func GenerateKeyPair() (*KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate x25519 key: %w", err)
	}
	return &KeyPair{
		priv: priv,
		pub:  priv.PublicKey(),
	}, nil
}

// PublicKeyBase64 returns the base64-encoded raw 32-byte X25519 public key.
func (kp *KeyPair) PublicKeyBase64() string {
	return base64.StdEncoding.EncodeToString(kp.pub.Bytes())
}

// PublicKeyBytes returns a copy of the raw 32-byte X25519 public key.
func (kp *KeyPair) PublicKeyBytes() []byte {
	b := kp.pub.Bytes()
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// Encrypt seals plaintext for recipientPubKeyBase64 using an ephemeral X25519
// key exchange and AES-256-GCM. aad binds the ciphertext to a context (e.g.,
// session ID) to prevent cross-session replay.
func Encrypt(recipientPubKeyBase64 string, plaintext []byte, aad []byte) (*SealedEnvelope, error) {
	recipBytes, err := base64.StdEncoding.DecodeString(recipientPubKeyBase64)
	if err != nil {
		return nil, fmt.Errorf("decode recipient public key: %w", err)
	}
	recipPub, err := ecdh.X25519().NewPublicKey(recipBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient x25519 public key: %w", err)
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ephemeral key: %w", err)
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()

	shared, err := ephPriv.ECDH(recipPub)
	if err != nil {
		return nil, fmt.Errorf("ecdh key agreement: %w", err)
	}
	defer ZeroBytes(shared)

	key := deriveKey(shared, ephPubBytes, recipBytes)
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	return &SealedEnvelope{
		EphemeralPubKey: base64.StdEncoding.EncodeToString(ephPubBytes),
		Nonce:           base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:      base64.StdEncoding.EncodeToString(ciphertext),
	}, nil
}

// Decrypt opens a SealedEnvelope using the recipient's private key.
func (kp *KeyPair) Decrypt(env *SealedEnvelope, aad []byte) ([]byte, error) {
	if env == nil {
		return nil, errors.New("nil sealed envelope")
	}
	ephPubBytes, err := base64.StdEncoding.DecodeString(env.EphemeralPubKey)
	if err != nil {
		return nil, fmt.Errorf("decode ephemeral public key: %w", err)
	}
	nonce, err := base64.StdEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("decode nonce: %w", err)
	}
	ciphertext, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("decode ciphertext: %w", err)
	}

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral x25519 public key: %w", err)
	}

	shared, err := kp.priv.ECDH(ephPub)
	if err != nil {
		return nil, fmt.Errorf("ecdh key agreement: %w", err)
	}
	defer ZeroBytes(shared)

	key := deriveKey(shared, ephPubBytes, kp.pub.Bytes())
	defer ZeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length: got %d, want %d", len(nonce), gcm.NonceSize())
	}

	plaintext, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt sealed envelope: %w", err)
	}
	return plaintext, nil
}

func deriveKey(shared, ephPub, recipPub []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domainSeparator))
	h.Write(shared)
	h.Write(ephPub)
	h.Write(recipPub)
	return h.Sum(nil)
}

// ZeroBytes overwrites a byte slice with zeros to minimize secret lifetime in RAM.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// SecureRemoveFile overwrites a file's contents with zeros before unlinking it.
func SecureRemoveFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return os.RemoveAll(path)
	}

	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err == nil {
		size := info.Size()
		if size > 0 {
			zeros := make([]byte, 4096)
			for remaining := size; remaining > 0; {
				n := int64(len(zeros))
				if remaining < n {
					n = remaining
				}
				if _, werr := f.Write(zeros[:n]); werr != nil {
					break
				}
				remaining -= n
			}
			_ = f.Sync()
		}
		_ = f.Close()
	}
	return os.Remove(path)
}
