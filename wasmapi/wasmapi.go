// Package wasmapi exposes the verifier through a JSON request/response
// contract so it can be called from JavaScript when compiled to WebAssembly.
// It is plain Go so the contract can be tested without a WASM runtime.
package wasmapi

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"

	securesbomverifier "github.com/shiftleftcyber/securesbom-verifier"
	"github.com/shiftleftcyber/securesbom-verifier/utils"
)

// Verification modes accepted in Request.Mode.
const (
	ModeCycloneDXEmbedded = "cyclonedx-embedded"
	ModeCycloneDXDetached = "cyclonedx-detached"
	ModeAIBOMEmbedded     = "aibom-embedded"
	ModeSPDXDetached      = "spdx-detached"
)

// Result codes returned in Response.Code.
const (
	CodeValid            = "valid"
	CodeSignatureInvalid = "signature_invalid"
	CodeInvalidSBOM      = "invalid_sbom"
	CodeMissingSignature = "missing_signature"
	CodeInvalidKey       = "invalid_key"
	CodeInvalidRequest   = "invalid_request"
	CodeError            = "error"
)

// Request is a single offline verification. Only v2 (RFC 8785) signatures are
// supported.
type Request struct {
	Mode string `json:"mode"`
	SBOM string `json:"sbom"`
	// Signature is the detached signature: the JSF signature object JSON for
	// CycloneDX, or the base64 signature for SPDX. Unused for embedded modes.
	Signature    string `json:"signature,omitempty"`
	PublicKeyPEM string `json:"publicKeyPem"`
}

// Response is the outcome of a verification.
type Response struct {
	Valid     bool   `json:"valid"`
	Code      string `json:"code"`
	Message   string `json:"message"`
	Algorithm string `json:"algorithm,omitempty"`
}

// Verify runs a JSON-encoded Request and returns a JSON-encoded Response.
func Verify(requestJSON []byte) []byte {
	out, _ := json.Marshal(verify(requestJSON))
	return out
}

func verify(requestJSON []byte) Response {
	var req Request
	if err := json.Unmarshal(requestJSON, &req); err != nil {
		return failure(CodeInvalidRequest, "request must be a JSON object")
	}
	if strings.TrimSpace(req.SBOM) == "" {
		return failure(CodeInvalidRequest, "sbom is required")
	}
	if err := checkPublicKey(req.PublicKeyPEM); err != nil {
		return failure(CodeInvalidKey, err.Error())
	}

	v := securesbomverifier.NewVerifier()
	sbom := []byte(req.SBOM)
	var (
		result *securesbomverifier.VerificationResult
		err    error
	)

	switch req.Mode {
	case ModeCycloneDXEmbedded:
		result, err = v.VerifyCycloneDXEmbeddedVersioned(sbom, req.PublicKeyPEM, securesbomverifier.VerificationV2)
	case ModeCycloneDXDetached:
		if strings.TrimSpace(req.Signature) == "" {
			return failure(CodeMissingSignature, "detached signature is required")
		}
		result, err = v.VerifyCycloneDXDetachedVersioned(sbom, []byte(req.Signature), req.PublicKeyPEM, securesbomverifier.VerificationV2)
	case ModeAIBOMEmbedded:
		result, err = v.VerifyAIBOMEmbeddedVersioned(sbom, req.PublicKeyPEM, securesbomverifier.VerificationV2)
	case ModeSPDXDetached:
		signature := strings.TrimSpace(req.Signature)
		if signature == "" {
			return failure(CodeMissingSignature, "detached signature is required")
		}
		result, err = v.VerifySPDXDetachedVersioned(sbom, signature, req.PublicKeyPEM, securesbomverifier.VerificationV2)
	default:
		return failure(CodeInvalidRequest, "unsupported mode")
	}

	if err != nil {
		return failure(classify(err), err.Error())
	}

	return Response{
		Valid:     true,
		Code:      CodeValid,
		Message:   result.Message,
		Algorithm: "ES256",
	}
}

func checkPublicKey(publicKeyPEM string) error {
	if strings.TrimSpace(publicKeyPEM) == "" {
		return errors.New("public key is required")
	}
	block, _ := pem.Decode([]byte(utils.NormalizePublicKeyPEM(publicKeyPEM)))
	if block == nil {
		return errors.New("public key must be PEM encoded")
	}
	if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
		return errors.New("public key could not be parsed")
	}
	return nil
}

func classify(err error) string {
	msg := err.Error()
	switch {
	case errors.Is(err, securesbomverifier.ErrSignatureFail):
		return CodeSignatureInvalid
	case errors.Is(err, securesbomverifier.ErrInvalidSBOM),
		strings.HasPrefix(msg, "failed to validate"),
		strings.HasPrefix(msg, "invalid "):
		return CodeInvalidSBOM
	case errors.Is(err, securesbomverifier.ErrMissingSignature),
		strings.Contains(msg, "signature"):
		return CodeMissingSignature
	default:
		return CodeError
	}
}

func failure(code, message string) Response {
	return Response{Code: code, Message: message}
}
