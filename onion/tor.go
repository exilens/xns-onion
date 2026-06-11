package onion

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"filippo.io/edwards25519"
)

const (
	hostnameFile = "hostname"
	publicFile   = "hs_ed25519_public_key"
	secretFile   = "hs_ed25519_secret_key"
)

type Service struct {
	PublicKey      []byte
	ExpandedSecret []byte
	Address        string
}

func WriteService(directory string, service Service) error {
	if err := verifyService(service); err != nil {
		return err
	}
	if err := ensureDirectory(directory); err != nil {
		return err
	}

	files := []struct {
		name string
		data []byte
	}{
		{secretFile, tagged("ed25519v1-secret", service.ExpandedSecret)},
		{publicFile, tagged("ed25519v1-public", service.PublicKey)},
		{hostnameFile, []byte(service.Address + "\n")},
	}
	for _, file := range files {
		if _, err := os.Lstat(filepath.Join(directory, file.name)); err == nil {
			return fmt.Errorf("%s already exists", filepath.Join(directory, file.name))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}

	var written []string
	for _, file := range files {
		path := filepath.Join(directory, file.name)
		if err := writeExclusive(path, file.data, 0o600); err != nil {
			for _, created := range written {
				_ = os.Remove(created)
			}
			return err
		}
		written = append(written, path)
	}
	return nil
}

func ReadService(directory string) (Service, error) {
	secret, err := readTagged(filepath.Join(directory, secretFile), "ed25519v1-secret", 64)
	if err != nil {
		return Service{}, err
	}
	public, err := readTagged(filepath.Join(directory, publicFile), "ed25519v1-public", 32)
	if err != nil {
		return Service{}, err
	}
	derived, err := publicFromExpanded(secret)
	if err != nil {
		return Service{}, err
	}
	if subtle.ConstantTimeCompare(public, derived) != 1 {
		return Service{}, errors.New("Tor public and secret key files do not match")
	}

	address, err := Address(public)
	if err != nil {
		return Service{}, err
	}
	if raw, err := os.ReadFile(filepath.Join(directory, hostnameFile)); err == nil {
		if string(bytes.TrimSpace(raw)) != address {
			return Service{}, errors.New("hostname does not match the Tor key files")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Service{}, err
	}
	return Service{PublicKey: public, ExpandedSecret: secret, Address: address}, nil
}

func verifyService(service Service) error {
	if len(service.PublicKey) != 32 {
		return errors.New("public key must be 32 bytes")
	}
	if len(service.ExpandedSecret) != 64 {
		return errors.New("expanded secret key must be 64 bytes")
	}
	derived, err := publicFromExpanded(service.ExpandedSecret)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(service.PublicKey, derived) != 1 {
		return errors.New("public and secret keys do not match")
	}
	address, err := Address(service.PublicKey)
	if err != nil {
		return err
	}
	if service.Address != address {
		return errors.New("onion address does not match the public key")
	}
	return nil
}

func publicFromExpanded(secret []byte) ([]byte, error) {
	if len(secret) != 64 {
		return nil, errors.New("expanded secret key must be 64 bytes")
	}
	scalar, err := edwards25519.NewScalar().SetBytesWithClamping(secret[:32])
	if err != nil {
		return nil, err
	}
	return edwards25519.NewIdentityPoint().ScalarBaseMult(scalar).Bytes(), nil
}

func tagged(kind string, data []byte) []byte {
	header := make([]byte, 32)
	copy(header, "== "+kind+": type0 ==")
	return append(header, data...)
}

func readTagged(path, kind string, size int) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) != 32+size {
		return nil, fmt.Errorf("%s has an invalid length", path)
	}
	want := tagged(kind, nil)
	if !bytes.Equal(raw[:32], want[:32]) {
		return nil, fmt.Errorf("%s has an invalid Tor key header", path)
	}
	return append([]byte(nil), raw[32:]...), nil
}

func ensureDirectory(path string) error {
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return os.MkdirAll(path, 0o700)
	case err != nil:
		return err
	case !info.IsDir():
		return errors.New("service destination is not a directory")
	default:
		return os.Chmod(path, 0o700)
	}
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmpPath, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists", path)
		}
		return err
	}
	return nil
}
