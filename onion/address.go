package onion

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"strings"
)

const (
	onionSuffix  = ".onion"
	onionVersion = byte(3)
)

var onionEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func Address(publicKey []byte) (string, error) {
	if len(publicKey) != 32 {
		return "", errors.New("public key must be 32 bytes")
	}
	if err := validOwnerPoint(publicKey); err != nil {
		return "", err
	}

	raw := make([]byte, 35)
	copy(raw, publicKey)
	copy(raw[32:34], checksum(publicKey))
	raw[34] = onionVersion
	return strings.ToLower(onionEncoding.EncodeToString(raw)) + onionSuffix, nil
}

func PublicKey(address string) ([]byte, error) {
	address = strings.ToLower(strings.TrimSpace(address))
	address = strings.TrimSuffix(address, ".")
	if !strings.HasSuffix(address, onionSuffix) {
		return nil, errors.New("address must end in .onion")
	}

	label := strings.TrimSuffix(address, onionSuffix)
	if len(label) != 56 || strings.Contains(label, ".") {
		return nil, errors.New("address is not a Tor v3 onion address")
	}
	raw, err := onionEncoding.DecodeString(strings.ToUpper(label))
	if err != nil || len(raw) != 35 {
		return nil, errors.New("address has invalid base32 encoding")
	}
	if raw[34] != onionVersion {
		return nil, errors.New("address has an unsupported version")
	}
	if subtle.ConstantTimeCompare(raw[32:34], checksum(raw[:32])) != 1 {
		return nil, errors.New("address checksum does not match")
	}
	public := append([]byte(nil), raw[:32]...)
	if err := validOwnerPoint(public); err != nil {
		return nil, err
	}
	return public, nil
}

func checksum(publicKey []byte) []byte {
	input := make([]byte, 0, len(".onion checksum")+33)
	input = append(input, ".onion checksum"...)
	input = append(input, publicKey...)
	input = append(input, onionVersion)
	sum := sha3.Sum256(input)
	return sum[:2]
}
