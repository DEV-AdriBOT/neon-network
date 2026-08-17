package app

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type signer struct {
	private ed25519.PrivateKey
	Public  string
	KeyID   string
}

func loadSigner(path string) (*signer, error) {
	var private ed25519.PrivateKey
	data, err := os.ReadFile(path)
	if err == nil {
		raw, decodeErr := base64.RawStdEncoding.DecodeString(string(data))
		if decodeErr != nil || len(raw) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid signing key")
		}
		private = ed25519.PrivateKey(raw)
	} else if os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		_, private, err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, []byte(base64.RawStdEncoding.EncodeToString(private)), 0600); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}
	public := private.Public().(ed25519.PublicKey)
	publicText := base64.RawStdEncoding.EncodeToString(public)
	return &signer{private: private, Public: publicText, KeyID: publicText[:12]}, nil
}

func (s *signer) sign(value any) (string, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(s.private, payload)), nil
}

func (s *signer) signBytes(payload []byte) string {
	return base64.RawStdEncoding.EncodeToString(ed25519.Sign(s.private, payload))
}
