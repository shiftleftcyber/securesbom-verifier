package application

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// VerifyCycloneDXDetachedVersioned verifies a CycloneDX SBOM against a detached
// JSF-style signature envelope. SecureSBOM signs the SBOM with the envelope
// attached at the top-level signature property, so verification re-attaches it
// and runs the embedded verification path.
func (v *VerifierApp) VerifyCycloneDXDetachedVersioned(
	sbom []byte,
	signatureEnvelope []byte,
	publicKeyPEM string,
	version VerificationVersion,
) (*VerificationResult, error) {
	if version != VerificationV2 {
		return nil, errors.New("detached CycloneDX verification requires verification version v2")
	}

	attached, err := attachCycloneDXSignature(sbom, signatureEnvelope)
	if err != nil {
		return nil, err
	}

	return v.VerifyCycloneDXEmbeddedV2(attached, publicKeyPEM)
}

func attachCycloneDXSignature(sbom []byte, signatureEnvelope []byte) ([]byte, error) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(sbom))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("%w: invalid SBOM JSON: %v", ErrInvalidSBOM, err)
	}

	var envelope map[string]any
	dec = json.NewDecoder(bytes.NewReader(signatureEnvelope))
	dec.UseNumber()
	if err := dec.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("%w: detached signature must be a JSON signature object: %v", ErrMissingSig, err)
	}
	if _, ok := envelope["value"].(string); !ok {
		return nil, fmt.Errorf("%w: detached signature value missing", ErrMissingSig)
	}

	obj[signatureProperty] = envelope

	attached, err := json.Marshal(obj)
	if err != nil {
		return nil, fmt.Errorf("failed to serialize JSON: %w", err)
	}
	return attached, nil
}
