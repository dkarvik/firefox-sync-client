package syncclient

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/binary"
	"io"

	"github.com/joomcode/errorx"
	"golang.org/x/crypto/hkdf"
)

// Web Push message encryption (RFC 8291, aes128gcm), as used by FxA device commands.

const (
	webPushSaltLen   = 16
	webPushKeyLen    = 65
	webPushHeaderLen = webPushSaltLen + 4 + 1
	webPushMinRecord = 4096
	gcmTagLen        = 16
)

func hkdfExpand(prk []byte, info []byte, size int) ([]byte, error) {
	out := make([]byte, size)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, prk, info), out); err != nil {
		return nil, errorx.Decorate(err, "hkdf failed")
	}
	return out, nil
}

func webPushKeys(shared, authSecret, uaPublic, asPublic, salt []byte) (cipher.AEAD, []byte, error) {
	info := append([]byte("WebPush: info\x00"), uaPublic...)
	info = append(info, asPublic...)

	ikm, err := hkdfExpand(hkdf.Extract(sha256.New, shared, authSecret), info, 32)
	if err != nil {
		return nil, nil, err
	}
	prk := hkdf.Extract(sha256.New, ikm, salt)

	key, err := hkdfExpand(prk, []byte("Content-Encoding: aes128gcm\x00"), 16)
	if err != nil {
		return nil, nil, err
	}
	nonce, err := hkdfExpand(prk, []byte("Content-Encoding: nonce\x00"), 12)
	if err != nil {
		return nil, nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, errorx.Decorate(err, "aes failed")
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, errorx.Decorate(err, "gcm failed")
	}
	return aead, nonce, nil
}

func webPushEncryptWith(plaintext []byte, uaPublic []byte, authSecret []byte, asPrivate *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	uaKey, err := ecdh.P256().NewPublicKey(uaPublic)
	if err != nil {
		return nil, errorx.Decorate(err, "invalid recipient public key")
	}
	shared, err := asPrivate.ECDH(uaKey)
	if err != nil {
		return nil, errorx.Decorate(err, "ecdh failed")
	}
	asPublic := asPrivate.PublicKey().Bytes()

	aead, nonce, err := webPushKeys(shared, authSecret, uaPublic, asPublic, salt)
	if err != nil {
		return nil, err
	}

	recordSize := max(webPushMinRecord, len(plaintext)+1+gcmTagLen)

	out := append([]byte{}, salt...)
	out = binary.BigEndian.AppendUint32(out, uint32(recordSize))
	out = append(out, byte(len(asPublic)))
	out = append(out, asPublic...)

	record := append(append([]byte{}, plaintext...), 0x02)
	return aead.Seal(out, nonce, record, nil), nil
}

func webPushEncrypt(plaintext []byte, uaPublic []byte, authSecret []byte) ([]byte, error) {
	asPrivate, err := ecdh.P256().GenerateKey(randReader{})
	if err != nil {
		return nil, errorx.Decorate(err, "failed to generate key")
	}
	return webPushEncryptWith(plaintext, uaPublic, authSecret, asPrivate, randBytes(webPushSaltLen))
}

func webPushDecrypt(message []byte, uaPrivate *ecdh.PrivateKey, authSecret []byte) ([]byte, error) {
	if len(message) < webPushHeaderLen+webPushKeyLen {
		return nil, errorx.InternalError.New("encrypted message is too short")
	}
	salt := message[:webPushSaltLen]
	recordSize := int(binary.BigEndian.Uint32(message[webPushSaltLen:]))
	if int(message[webPushSaltLen+4]) != webPushKeyLen || recordSize <= gcmTagLen+1 {
		return nil, errorx.InternalError.New("invalid encryption header")
	}
	asPublic := message[webPushHeaderLen : webPushHeaderLen+webPushKeyLen]
	body := message[webPushHeaderLen+webPushKeyLen:]

	asKey, err := ecdh.P256().NewPublicKey(asPublic)
	if err != nil {
		return nil, errorx.Decorate(err, "invalid sender public key")
	}
	shared, err := uaPrivate.ECDH(asKey)
	if err != nil {
		return nil, errorx.Decorate(err, "ecdh failed")
	}
	aead, baseNonce, err := webPushKeys(shared, authSecret, uaPrivate.PublicKey().Bytes(), asPublic, salt)
	if err != nil {
		return nil, err
	}

	var out []byte
	for seq := uint64(0); len(body) > 0; seq++ {
		n := min(recordSize, len(body))
		nonce := append([]byte{}, baseNonce...)
		for i := 0; i < 8; i++ {
			nonce[len(nonce)-1-i] ^= byte(seq >> (8 * i))
		}
		record, err := aead.Open(nil, nonce, body[:n], nil)
		if err != nil {
			return nil, errorx.Decorate(err, "failed to decrypt message")
		}
		body = body[n:]

		end := len(record) - 1
		for end >= 0 && record[end] == 0 {
			end--
		}
		if end < 0 || (len(body) == 0 && record[end] != 0x02) || (len(body) > 0 && record[end] != 0x01) {
			return nil, errorx.InternalError.New("invalid record padding")
		}
		out = append(out, record[:end]...)
	}
	return out, nil
}

type randReader struct{}

func (randReader) Read(p []byte) (int, error) {
	return copy(p, randBytes(len(p))), nil
}
