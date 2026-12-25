package metadata

// PasskeyAuthenticator is a type that represents the schema from the Passkey Developer AAGUID listing.
//
// See: https://github.com/passkeydeveloper/passkey-authenticator-aaguids
//
// Deprecated: the Passkey Developer AAGUID listing has been officially deprecated upstream in favor of the FIDO
// Metadata Service. The listing will be an empty object from January 6, 2027, and the repository will be archived on
// July 6, 2027. Use [ConveniencePayloadJSON] with the [ProductionConvenienceMDSURL] instead. This type will be removed
// in a future release.
type PasskeyAuthenticator map[string]PassKeyAuthenticatorAAGUID

// PassKeyAuthenticatorAAGUID is a type that represents the individual schema entry from the Passkey Developer AAGUID
// listing. Used with [PasskeyAuthenticator].
//
// See: https://github.com/passkeydeveloper/passkey-authenticator-aaguids
//
// Deprecated: the Passkey Developer AAGUID listing has been officially deprecated upstream in favor of the FIDO
// Metadata Service. The listing will be an empty object from January 6, 2027, and the repository will be archived on
// July 6, 2027. Use [ConvenienceDetailsJSON] instead. This type will be removed in a future release.
type PassKeyAuthenticatorAAGUID struct {
	Name      string `json:"name"`
	IconDark  string `json:"icon_dark,omitempty"`
	IconLight string `json:"icon_light,omitempty"`
}
