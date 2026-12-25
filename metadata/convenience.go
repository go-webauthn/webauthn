package metadata

import (
	"encoding/json"
	"fmt"
)

// conveniencePayloadKeyNumber is the only member of the Convenience Metadata Payload that is not an AAGUID.
const conveniencePayloadKeyNumber = "no"

// ConveniencePayloadJSON is the JSON representation of the ConvenienceMetadataPayload dictionary served by the FIDO
// Convenience Metadata Service.
//
// The wire format is a single flat object where the serial number and the entries are siblings, i.e. the "no" member
// sits alongside one member per AAGUID. This type separates the two when decoding and flattens them when encoding.
//
// Unlike the Metadata BLOB this payload is not signed, and it only carries information intended to be displayed to
// users. It MUST NOT be used to make trust decisions.
//
// See: https://fidoalliance.org/specs/mds/fido-convenience-metadata-service-v1.0-ps-20250521.html
type ConveniencePayloadJSON struct {
	// Number is the serial number of this Convenience Metadata Payload. This serial number MUST be incremented
	// whenever the contents of either this payload or the Metadata BLOB Payload changes.
	Number int

	// Entries contains the convenience details of each authenticator keyed by the AAGUID.
	Entries map[string]ConvenienceDetailsJSON
}

// UnmarshalJSON implements [json.Unmarshaler].
func (j *ConveniencePayloadJSON) UnmarshalJSON(data []byte) (err error) {
	var raw map[string]json.RawMessage

	if err = json.Unmarshal(data, &raw); err != nil {
		return err
	}

	value, ok := raw[conveniencePayloadKeyNumber]
	if !ok {
		return fmt.Errorf("error decoding convenience metadata payload: the '%s' member is missing", conveniencePayloadKeyNumber)
	}

	var number *int

	if err = json.Unmarshal(value, &number); err != nil {
		return fmt.Errorf("error decoding convenience metadata payload: error decoding the '%s' member: %w", conveniencePayloadKeyNumber, err)
	}

	if number == nil {
		return fmt.Errorf("error decoding convenience metadata payload: the '%s' member must not be null", conveniencePayloadKeyNumber)
	}

	payload := ConveniencePayloadJSON{
		Number:  *number,
		Entries: make(map[string]ConvenienceDetailsJSON, len(raw)-1),
	}

	for key, value := range raw {
		if key == conveniencePayloadKeyNumber {
			continue
		}

		var details ConvenienceDetailsJSON

		if err = json.Unmarshal(value, &details); err != nil {
			return fmt.Errorf("error decoding convenience metadata payload: error decoding the '%s' member: %w", key, err)
		}

		payload.Entries[key] = details
	}

	*j = payload

	return nil
}

// MarshalJSON implements [json.Marshaler].
func (j ConveniencePayloadJSON) MarshalJSON() (data []byte, err error) {
	raw := make(map[string]any, len(j.Entries)+1)

	for key, value := range j.Entries {
		if key == conveniencePayloadKeyNumber {
			return nil, fmt.Errorf("error encoding convenience metadata payload: the '%s' member is not a valid entry key", conveniencePayloadKeyNumber)
		}

		raw[key] = value
	}

	raw[conveniencePayloadKeyNumber] = j.Number

	return json.Marshal(raw)
}

// ConvenienceDetailsJSON is the JSON representation of the ConvenienceDetails dictionary which describes a single
// authenticator in the [ConveniencePayloadJSON].
//
// See: https://fidoalliance.org/specs/mds/fido-convenience-metadata-service-v1.0-ps-20250521.html
type ConvenienceDetailsJSON struct {
	// FriendlyNames contains friendly names of the authenticator in multiple languages keyed by the IETF language tag.
	// The "en-US" name is mandatory.
	FriendlyNames map[string]string `json:"friendlyNames,omitempty"`

	// Icon is a data: URL encoded PNG or SVG (light mode) icon for the Authenticator.
	Icon string `json:"icon,omitempty"`

	// IconDark is a data: URL encoded SVG dark mode icon for the Authenticator.
	IconDark string `json:"iconDark,omitempty"`

	// ProviderLogoLight is a data: URL encoded SVG light mode icon for the provider.
	ProviderLogoLight string `json:"providerLogoLight,omitempty"`

	// ProviderLogoDark is a data: URL encoded SVG dark mode icon for the provider.
	ProviderLogoDark string `json:"providerLogoDark,omitempty"`
}
