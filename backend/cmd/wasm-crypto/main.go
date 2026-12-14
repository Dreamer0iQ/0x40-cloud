//go:build js && wasm

package main

import (
	"syscall/js"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
)

// Version is embedded into Ox40Crypto.version and may be overridden via -ldflags "-X main.Version=...".
var Version = "2.11.0"

func uint8ArrayFromBytes(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(arr, b)
	return arr
}

func bytesFromUint8Array(v js.Value) []byte {
	n := v.Get("byteLength").Int()
	out := make([]byte, n)
	js.CopyBytesToGo(out, v)
	return out
}

func jsErrorResult(err error) map[string]any {
	return map[string]any{"error": err.Error()}
}

func generatePQKeypair(_ js.Value, _ []js.Value) any {
	priv, pub, err := crypto.GenerateHybridKeypair()
	if err != nil {
		return jsErrorResult(err)
	}
	defer priv.Zeroize()

	return map[string]any{
		"publicKey":   pub.String(),
		"privateKey":  priv.String(),
		"fingerprint": pub.Fingerprint(),
		"suite":       "X25519 + ML-KEM-768",
	}
}

func encryptPQFile(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return map[string]any{"error": "usage: encryptPQFile(plaintextUint8Array, pqPublicKey, objectKey)"}
	}
	plain := bytesFromUint8Array(args[0])
	defer clear(plain)
	pubKey := args[1].String()
	objectKey := args[2].String()

	ct, shaHex, err := crypto.EncryptPQBytes(pubKey, objectKey, plain)
	if err != nil {
		return jsErrorResult(err)
	}
	return map[string]any{
		"ciphertext":      uint8ArrayFromBytes(ct),
		"plaintextSha256": shaHex,
		"encryptedSize":   len(ct),
	}
}

func decryptPQFile(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return map[string]any{"error": "usage: decryptPQFile(ciphertextUint8Array, pqPrivateKey, objectKey)"}
	}
	ct := bytesFromUint8Array(args[0])
	privKey := args[1].String()
	objectKey := args[2].String()

	plain, shaHex, err := crypto.DecryptPQBytes(privKey, objectKey, ct)
	if err != nil {
		return jsErrorResult(err)
	}
	defer clear(plain)
	return map[string]any{
		"plaintext": uint8ArrayFromBytes(plain),
		"sha256":    shaHex,
	}
}

func encryptZKFile(_ js.Value, args []js.Value) any {
	if len(args) < 2 {
		return map[string]any{"error": "usage: encryptZKFile(plaintextUint8Array, objectKey)"}
	}
	plain := bytesFromUint8Array(args[0])
	defer clear(plain)
	objectKey := args[1].String()

	ct, keyB64, shaHex, err := crypto.EncryptZKBytes(objectKey, plain)
	if err != nil {
		return jsErrorResult(err)
	}
	return map[string]any{
		"ciphertext":      uint8ArrayFromBytes(ct),
		"keyB64":          keyB64,
		"plaintextSha256": shaHex,
		"encryptedSize":   len(ct),
	}
}

func decryptZKFile(_ js.Value, args []js.Value) any {
	if len(args) < 3 {
		return map[string]any{"error": "usage: decryptZKFile(ciphertextUint8Array, keyB64, objectKey)"}
	}
	ct := bytesFromUint8Array(args[0])
	keyB64 := args[1].String()
	objectKey := args[2].String()

	plain, shaHex, err := crypto.DecryptZKBytes(keyB64, objectKey, ct)
	if err != nil {
		return jsErrorResult(err)
	}
	defer clear(plain)
	return map[string]any{
		"plaintext": uint8ArrayFromBytes(plain),
		"sha256":    shaHex,
	}
}

func main() {
	api := js.Global().Get("Object").New()
	api.Set("version", Version)
	api.Set("suite", "0X40V2 / X25519 + ML-KEM-768")
	api.Set("generatePQKeypair", js.FuncOf(generatePQKeypair))
	api.Set("encryptPQFile", js.FuncOf(encryptPQFile))
	api.Set("decryptPQFile", js.FuncOf(decryptPQFile))
	api.Set("encryptZKFile", js.FuncOf(encryptZKFile))
	api.Set("decryptZKFile", js.FuncOf(decryptZKFile))

	js.Global().Set("Ox40Crypto", api)

	// Keep the WASM runtime alive for subsequent JS calls.
	select {}
}
