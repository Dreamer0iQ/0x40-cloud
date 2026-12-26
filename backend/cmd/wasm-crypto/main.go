//go:build js && wasm

package main

import (
	"fmt"
	"syscall/js"

	"github.com/Dreamer0iQ/0x40-cloud/backend/internal/crypto"
)

// Version is embedded into Ox40Crypto.version and may be overridden via -ldflags "-X main.Version=...".
var Version = "2.13.1"

func uint8ArrayFromBytes(b []byte) js.Value {
	arr := js.Global().Get("Uint8Array").New(len(b))
	if len(b) > 0 {
		js.CopyBytesToJS(arr, b)
	}
	return arr
}

func bytesFromUint8Array(v js.Value) ([]byte, error) {
	uint8ArrayCtor := js.Global().Get("Uint8Array")
	if v.Type() != js.TypeObject || uint8ArrayCtor.Type() != js.TypeFunction || !v.InstanceOf(uint8ArrayCtor) {
		return nil, fmt.Errorf("expected Uint8Array payload (got %s)", v.Type())
	}
	arrayBufferCtor := js.Global().Get("ArrayBuffer")
	if arrayBufferCtor.Type() == js.TypeFunction && !arrayBufferCtor.Call("isView", v).Bool() {
		return nil, fmt.Errorf("expected genuine Uint8Array view")
	}
	bl := v.Get("byteLength")
	if bl.Type() != js.TypeNumber {
		return nil, fmt.Errorf("Uint8Array byteLength must be a number (got %s)", bl.Type())
	}
	n, err := validateWasmByteLength(bl.Float())
	if err != nil {
		return nil, err
	}
	out := make([]byte, n)
	if n > 0 {
		copied := js.CopyBytesToGo(out, v)
		if copied != n {
			clear(out)
			return nil, fmt.Errorf("short copy from Uint8Array: copied %d of %d bytes", copied, n)
		}
	}
	return out, nil
}

func requireJSString(v js.Value, argName string) (string, error) {
	if v.Type() != js.TypeString {
		return "", fmt.Errorf("%s must be a string (got %s)", argName, v.Type())
	}
	return v.String(), nil
}

func safeJSFunc(fn func(js.Value, []js.Value) any) js.Func {
	return js.FuncOf(func(this js.Value, args []js.Value) (res any) {
		defer func() {
			if r := recover(); r != nil {
				res = map[string]any{"error": fmt.Sprintf("wasm panic recovered: %v", r)}
			}
		}()
		return fn(this, args)
	})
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
	pubKey, err := requireJSString(args[1], "pqPublicKey")
	if err != nil {
		return jsErrorResult(err)
	}
	objectKey, err := requireJSString(args[2], "objectKey")
	if err != nil {
		return jsErrorResult(err)
	}
	plain, err := bytesFromUint8Array(args[0])
	if err != nil {
		return jsErrorResult(err)
	}
	defer clear(plain)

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
	privKey, err := requireJSString(args[1], "pqPrivateKey")
	if err != nil {
		return jsErrorResult(err)
	}
	objectKey, err := requireJSString(args[2], "objectKey")
	if err != nil {
		return jsErrorResult(err)
	}
	ct, err := bytesFromUint8Array(args[0])
	if err != nil {
		return jsErrorResult(err)
	}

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
	objectKey, err := requireJSString(args[1], "objectKey")
	if err != nil {
		return jsErrorResult(err)
	}
	plain, err := bytesFromUint8Array(args[0])
	if err != nil {
		return jsErrorResult(err)
	}
	defer clear(plain)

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
	keyB64, err := requireJSString(args[1], "keyB64")
	if err != nil {
		return jsErrorResult(err)
	}
	objectKey, err := requireJSString(args[2], "objectKey")
	if err != nil {
		return jsErrorResult(err)
	}
	ct, err := bytesFromUint8Array(args[0])
	if err != nil {
		return jsErrorResult(err)
	}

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
	api.Set("generatePQKeypair", safeJSFunc(generatePQKeypair))
	api.Set("encryptPQFile", safeJSFunc(encryptPQFile))
	api.Set("decryptPQFile", safeJSFunc(decryptPQFile))
	api.Set("encryptZKFile", safeJSFunc(encryptZKFile))
	api.Set("decryptZKFile", safeJSFunc(decryptZKFile))

	js.Global().Set("Ox40Crypto", api)

	// Keep the WASM runtime alive for subsequent JS calls.
	select {}
}
