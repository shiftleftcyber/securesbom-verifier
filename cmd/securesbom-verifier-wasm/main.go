//go:build js && wasm

// Command securesbom-verifier-wasm exposes the offline verifier to JavaScript.
//
// After the module starts it defines globalThis.securesbomVerifier with:
//
//	verify(requestJSON: string): string  // see package wasmapi for the contract
//	version: string
package main

import (
	"syscall/js"

	"github.com/shiftleftcyber/securesbom-verifier/wasmapi"
)

var version = "dev"

func main() {
	verify := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) != 1 || args[0].Type() != js.TypeString {
			return string(wasmapi.Verify(nil))
		}
		return string(wasmapi.Verify([]byte(args[0].String())))
	})

	js.Global().Set("securesbomVerifier", js.ValueOf(map[string]any{
		"verify":  verify,
		"version": version,
	}))

	select {}
}
