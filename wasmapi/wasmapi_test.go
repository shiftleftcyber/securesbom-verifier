package wasmapi

import (
	"encoding/json"
	"testing"

	"github.com/shiftleftcyber/securesbom-verifier/testsupport"
)

func run(t *testing.T, req Request) Response {
	t.Helper()

	in, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}

	var resp Response
	if err := json.Unmarshal(Verify(in), &resp); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	return resp
}

func detach(t *testing.T, signed []byte) (string, string) {
	t.Helper()

	var obj map[string]any
	if err := json.Unmarshal(signed, &obj); err != nil {
		t.Fatalf("unmarshal signed SBOM: %v", err)
	}
	envelope, err := json.Marshal(obj["signature"])
	if err != nil {
		t.Fatalf("marshal envelope: %v", err)
	}
	delete(obj, "signature")
	sbom, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal SBOM: %v", err)
	}
	return string(sbom), string(envelope)
}

func TestVerify_ValidModes(t *testing.T) {
	cdx, cdxKey := testsupport.SignedCycloneDXV2(t, "ES256")
	cdxSBOM, cdxEnvelope := detach(t, cdx)
	aiBOM, aiBOMKey := testsupport.SignedAIBOMV2(t, "ES256")
	spdx, spdxKey, spdxSig := testsupport.SignedSPDXDetachedV2(t)

	tests := map[string]Request{
		"cyclonedx embedded": {Mode: ModeCycloneDXEmbedded, SBOM: string(cdx), PublicKeyPEM: cdxKey},
		"cyclonedx detached": {Mode: ModeCycloneDXDetached, SBOM: cdxSBOM, Signature: cdxEnvelope, PublicKeyPEM: cdxKey},
		"ai-bom embedded":    {Mode: ModeAIBOMEmbedded, SBOM: string(aiBOM), PublicKeyPEM: aiBOMKey},
		"spdx detached":      {Mode: ModeSPDXDetached, SBOM: string(spdx), Signature: spdxSig, PublicKeyPEM: spdxKey},
	}

	for name, req := range tests {
		t.Run(name, func(t *testing.T) {
			resp := run(t, req)
			if !resp.Valid || resp.Code != CodeValid {
				t.Fatalf("expected valid, got %+v", resp)
			}
		})
	}
}

func TestVerify_WrongKeyIsSignatureInvalid(t *testing.T) {
	cdx, _ := testsupport.SignedCycloneDXV2(t, "ES256")
	_, otherKey := testsupport.GenerateKeyPair(t)

	resp := run(t, Request{Mode: ModeCycloneDXEmbedded, SBOM: string(cdx), PublicKeyPEM: otherKey})
	if resp.Valid || resp.Code != CodeSignatureInvalid {
		t.Fatalf("expected signature_invalid, got %+v", resp)
	}
}

func TestVerify_TamperedSBOMIsSignatureInvalid(t *testing.T) {
	spdx, key, sig := testsupport.SignedSPDXDetachedV2(t)

	var obj map[string]any
	if err := json.Unmarshal(spdx, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	obj["name"] = "tampered"
	tampered, _ := json.Marshal(obj)

	resp := run(t, Request{Mode: ModeSPDXDetached, SBOM: string(tampered), Signature: sig, PublicKeyPEM: key})
	if resp.Code != CodeSignatureInvalid {
		t.Fatalf("expected signature_invalid, got %+v", resp)
	}
}

func TestVerify_ReformattedSBOMStaysValid(t *testing.T) {
	spdx, key, sig := testsupport.SignedSPDXDetachedV2(t)

	var obj map[string]any
	if err := json.Unmarshal(spdx, &obj); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	pretty, _ := json.MarshalIndent(obj, "", "    ")

	resp := run(t, Request{Mode: ModeSPDXDetached, SBOM: string(pretty), Signature: sig, PublicKeyPEM: key})
	if !resp.Valid {
		t.Fatalf("expected valid after reformatting, got %+v", resp)
	}
}

func TestVerify_Failures(t *testing.T) {
	cdx, key := testsupport.SignedCycloneDXV2(t, "ES256")
	cdxSBOM, _ := detach(t, cdx)

	tests := map[string]struct {
		req  Request
		want string
	}{
		"missing key":         {Request{Mode: ModeCycloneDXEmbedded, SBOM: string(cdx)}, CodeInvalidKey},
		"garbage key":         {Request{Mode: ModeCycloneDXEmbedded, SBOM: string(cdx), PublicKeyPEM: "not a key"}, CodeInvalidKey},
		"unknown mode":        {Request{Mode: "xml", SBOM: string(cdx), PublicKeyPEM: key}, CodeInvalidRequest},
		"empty sbom":          {Request{Mode: ModeCycloneDXEmbedded, PublicKeyPEM: key}, CodeInvalidRequest},
		"unsigned embedded":   {Request{Mode: ModeCycloneDXEmbedded, SBOM: cdxSBOM, PublicKeyPEM: key}, CodeMissingSignature},
		"detached no sig":     {Request{Mode: ModeCycloneDXDetached, SBOM: cdxSBOM, PublicKeyPEM: key}, CodeMissingSignature},
		"detached bad sig":    {Request{Mode: ModeCycloneDXDetached, SBOM: cdxSBOM, Signature: "abc", PublicKeyPEM: key}, CodeMissingSignature},
		"not json":            {Request{Mode: ModeCycloneDXEmbedded, SBOM: "{", PublicKeyPEM: key}, CodeInvalidSBOM},
		"schema invalid sbom": {Request{Mode: ModeCycloneDXEmbedded, SBOM: `{"bomFormat":"CycloneDX","specVersion":"1.6","components":"nope"}`, PublicKeyPEM: key}, CodeInvalidSBOM},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			resp := run(t, tt.req)
			if resp.Valid || resp.Code != tt.want {
				t.Fatalf("expected %s, got %+v", tt.want, resp)
			}
		})
	}
}

func TestVerify_MalformedRequest(t *testing.T) {
	var resp Response
	if err := json.Unmarshal(Verify([]byte("nope")), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Code != CodeInvalidRequest {
		t.Fatalf("expected invalid_request, got %+v", resp)
	}
}
