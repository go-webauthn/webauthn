package metadata

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConveniencePayloadJSONUnmarshalJSON(t *testing.T) {
	testCases := []struct {
		name     string
		have     string
		expected ConveniencePayloadJSON
		err      string
	}{
		{
			name: "ShouldDecodePayload",
			have: `{"no":85,"6f706c75-7366-6964-6f2d-70732d303031":{"friendlyNames":{"en-US":"Example Authenticator","de-DE":"Beispiel Authenticator"},"icon":"data:image/png;base64,AAAA","iconDark":"data:image/svg+xml;base64,BBBB","providerLogoLight":"data:image/svg+xml;base64,CCCC","providerLogoDark":"data:image/svg+xml;base64,DDDD"},"0bb43545-fd2c-4185-87dd-feb0b2916ace":{"friendlyNames":{"en-US":"Example Key"}}}`,
			expected: ConveniencePayloadJSON{
				Number: 85,
				Entries: map[string]ConvenienceDetailsJSON{
					"6f706c75-7366-6964-6f2d-70732d303031": {
						FriendlyNames: map[string]string{
							"en-US": "Example Authenticator",
							"de-DE": "Beispiel Authenticator",
						},
						Icon:              "data:image/png;base64,AAAA",
						IconDark:          "data:image/svg+xml;base64,BBBB",
						ProviderLogoLight: "data:image/svg+xml;base64,CCCC",
						ProviderLogoDark:  "data:image/svg+xml;base64,DDDD",
					},
					"0bb43545-fd2c-4185-87dd-feb0b2916ace": {
						FriendlyNames: map[string]string{
							"en-US": "Example Key",
						},
					},
				},
			},
		},
		{
			name: "ShouldDecodePayloadWithoutEntries",
			have: `{"no":1}`,
			expected: ConveniencePayloadJSON{
				Number:  1,
				Entries: map[string]ConvenienceDetailsJSON{},
			},
		},
		{
			name: "ShouldFailMissingNumber",
			have: `{"6f706c75-7366-6964-6f2d-70732d303031":{"friendlyNames":{"en-US":"Example Authenticator"}}}`,
			err:  "error decoding convenience metadata payload: the 'no' member is missing",
		},
		{
			name: "ShouldFailNullNumber",
			have: `{"no":null}`,
			err:  "error decoding convenience metadata payload: the 'no' member must not be null",
		},
		{
			name: "ShouldFailInvalidNumber",
			have: `{"no":"abc"}`,
			err:  "error decoding convenience metadata payload: error decoding the 'no' member: json: cannot unmarshal string into Go value of type int",
		},
		{
			name: "ShouldFailInvalidEntry",
			have: `{"no":1,"6f706c75-7366-6964-6f2d-70732d303031":"abc"}`,
			err:  "error decoding convenience metadata payload: error decoding the '6f706c75-7366-6964-6f2d-70732d303031' member: json: cannot unmarshal string into Go value of type metadata.ConvenienceDetailsJSON",
		},
		{
			name: "ShouldFailInvalidJSON",
			have: `[]`,
			err:  "json: cannot unmarshal array into Go value of type map[string]",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var actual ConveniencePayloadJSON

			err := json.Unmarshal([]byte(tc.have), &actual)

			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.Equal(t, tc.expected, actual)
		})
	}
}

func TestConveniencePayloadJSONMarshalJSON(t *testing.T) {
	testCases := []struct {
		name     string
		have     ConveniencePayloadJSON
		expected string
		err      string
	}{
		{
			name: "ShouldEncodePayload",
			have: ConveniencePayloadJSON{
				Number: 85,
				Entries: map[string]ConvenienceDetailsJSON{
					"6f706c75-7366-6964-6f2d-70732d303031": {
						FriendlyNames: map[string]string{
							"en-US": "Example Authenticator",
						},
						Icon:              "data:image/png;base64,AAAA",
						IconDark:          "data:image/svg+xml;base64,BBBB",
						ProviderLogoLight: "data:image/svg+xml;base64,CCCC",
						ProviderLogoDark:  "data:image/svg+xml;base64,DDDD",
					},
					"0bb43545-fd2c-4185-87dd-feb0b2916ace": {
						FriendlyNames: map[string]string{
							"en-US": "Example Key",
						},
					},
				},
			},
			expected: `{"no":85,"6f706c75-7366-6964-6f2d-70732d303031":{"friendlyNames":{"en-US":"Example Authenticator"},"icon":"data:image/png;base64,AAAA","iconDark":"data:image/svg+xml;base64,BBBB","providerLogoLight":"data:image/svg+xml;base64,CCCC","providerLogoDark":"data:image/svg+xml;base64,DDDD"},"0bb43545-fd2c-4185-87dd-feb0b2916ace":{"friendlyNames":{"en-US":"Example Key"}}}`,
		},
		{
			name:     "ShouldEncodePayloadWithoutEntries",
			have:     ConveniencePayloadJSON{Number: 1},
			expected: `{"no":1}`,
		},
		{
			name: "ShouldFailReservedEntryKey",
			have: ConveniencePayloadJSON{
				Number: 1,
				Entries: map[string]ConvenienceDetailsJSON{
					"no": {},
				},
			},
			err: "error encoding convenience metadata payload: the 'no' member is not a valid entry key",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := json.Marshal(tc.have)

			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)

				return
			}

			require.NoError(t, err)
			assert.JSONEq(t, tc.expected, string(actual))
		})
	}
}
