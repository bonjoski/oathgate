// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP 1.0 policy validation, and BONJOSKI_POLICY_OATHGATE
// startup enforcement for Oathgate via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Oathgate tool identifier.
	ToolName = "oathgate"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_OATHGATE"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_OATHGATE at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB (matching RFC-2026-12-19-101 §4.2).
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_OATHGATE fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_OATHGATE policy")

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP 1.0 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Oathgate.
type Policy struct {
	MaxSnapshots              int      `json:"max_snapshots"`
	MaxSnapshotBytes          int64    `json:"max_snapshot_bytes"`
	RequireOpenRoot           bool     `json:"require_open_root"`
	DenySymlinkEscape         bool     `json:"deny_symlink_escape"`
	AutoBookmarkOnDestructive bool     `json:"auto_bookmark_on_destructive"`
	ExcludedPaths             []string `json:"excluded_paths"`
}

// DefaultPolicy returns Oathgate's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		MaxSnapshots:              64,
		MaxSnapshotBytes:          536870912,
		RequireOpenRoot:           true,
		DenySymlinkEscape:         true,
		AutoBookmarkOnDestructive: true,
		ExcludedPaths:             []string{".git/config", "*.pem", "*.key"},
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Oathgate's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_OATHGATE if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) && pe.Code == "UNKNOWN_FIELD" {
			return Policy{}, true, fmt.Errorf("%w: field policy (UNKNOWN_FIELD): %s", ErrPolicyInvalid, pe.Message)
		}
		return Policy{}, true, fmt.Errorf("%w: %w", ErrPolicyInvalid, err)
	}
	if errs := validateExcludedPathsSafety(pol.ExcludedPaths); len(errs) > 0 {
		return Policy{}, true, fmt.Errorf("%w: field %s (%s): %s", ErrPolicyInvalid, errs[0].Field, errs[0].Code, errs[0].Message)
	}
	return pol, true, nil
}

// ValidateReader reads an EPVP 1.0 JSON request from r and validates the Oathgate policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	redactUnknownFieldErrors(resp.Errors)
	if len(raw) <= MaxRequestBytes && !hasParseError(resp.Errors) {
		var req Request
		if err := json.Unmarshal(raw, &req); err == nil && len(bytes.TrimSpace(req.Policy)) > 0 && len(req.Policy) <= MaxEnvPolicyBytes {
			extraErrs, extraWarnings := validateOathgateSemantics(req.Policy)
			if len(resp.Errors) == 0 {
				resp.Errors = append(resp.Errors, extraErrs...)
			}
			resp.Warnings = append(resp.Warnings, extraWarnings...)
		}
	}
	resp.Valid = len(resp.Errors) == 0
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	errs, warnings := validator().ValidatePolicyBlock(rawPolicy)
	redactUnknownFieldErrors(errs)
	if len(rawPolicy) <= MaxEnvPolicyBytes && !hasParseError(errs) {
		extraErrs, extraWarnings := validateOathgateSemantics(rawPolicy)
		if len(errs) == 0 {
			errs = append(errs, extraErrs...)
		}
		warnings = append(warnings, extraWarnings...)
	}
	return errs, warnings
}

func hasParseError(errs []ValidationError) bool {
	for _, e := range errs {
		switch e.Code {
		case "PAYLOAD_TOO_LARGE", "MALFORMED_JSON", "TRAILING_DATA", "EMPTY_INPUT":
			return true
		}
	}
	return false
}

func redactUnknownFieldErrors(errs []ValidationError) {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "policy"
		}
	}
}

func validateOathgateSemantics(rawPolicy []byte) ([]ValidationError, []string) {
	pol := DefaultPolicy()
	if err := json.Unmarshal(rawPolicy, &pol); err != nil {
		return nil, nil
	}
	var obj map[string]any
	_ = json.Unmarshal(rawPolicy, &obj)

	errs := validateExcludedPathsSafety(pol.ExcludedPaths)
	var warnings []string
	if v, ok := obj["require_open_root"].(bool); ok && !v {
		warnings = append(warnings, "require_open_root=false weakens os.OpenRoot worktree confinement")
	}
	if v, ok := obj["deny_symlink_escape"].(bool); ok && !v {
		warnings = append(warnings, "deny_symlink_escape=false weakens symlink containment")
	}
	if v, ok := obj["auto_bookmark_on_destructive"].(bool); ok && !v {
		warnings = append(warnings, "auto_bookmark_on_destructive=false weakens automatic pre-rewind safety checkpoints")
	}
	return errs, warnings
}

func validateExcludedPathsSafety(paths []string) []ValidationError {
	var errs []ValidationError
	for i, s := range paths {
		if strings.HasPrefix(s, "/") || strings.Contains(s, "..") {
			errs = append(errs, ValidationError{
				Field:   fmt.Sprintf("excluded_paths[%d]", i),
				Code:    "INVALID_VALUE",
				Message: fmt.Sprintf("excluded_paths[%d] must be worktree-relative without '..' or leading '/'", i),
			})
		}
	}
	return errs
}
