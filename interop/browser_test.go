package interop

import (
	"encoding/base64"
	"errors"
	"net"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/rod/lib/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/go-webauthn/webauthn/interop/rp"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

func TestBrowser_RegisterAndLogin(t *testing.T) {
	testCases := []struct {
		name     string
		have     webauthncose.COSEAlgorithmIdentifier
		haveConv protocol.ConveyancePreference
	}{
		{"ES256", webauthncose.AlgES256, protocol.PreferNoAttestation},
		{"RS256", webauthncose.AlgRS256, protocol.PreferNoAttestation},
		{"EdDSA", webauthncose.AlgEdDSA, protocol.PreferNoAttestation},
		{"ES256DirectAttestation", webauthncose.AlgES256, protocol.PreferDirectAttestation},
	}

	browser := newBrowser(t)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, browser, nil, nil)

			h.server.RegistrationOptions = []webauthn.RegistrationOption{
				webauthn.WithCredentialParameters([]protocol.CredentialParameter{{Type: protocol.PublicKeyCredentialType, Algorithm: tc.have}}),
				webauthn.WithConveyancePreference(tc.haveConv),
			}

			h.requireOK(h.register(nil))

			credentials := h.server.Credentials(username)
			require.Len(t, credentials, 1)

			registered := credentials[0]

			key, err := webauthncose.ParsePublicKey(registered.PublicKey)
			require.NoError(t, err)
			assert.Equal(t, int64(tc.have), keyAlgorithm(t, key))

			if tc.haveConv == protocol.PreferDirectAttestation {
				assert.NotEqual(t, string(protocol.AttestationFormatNone), registered.AttestationFormat)
			} else {
				assert.Equal(t, string(protocol.AttestationFormatNone), registered.AttestationFormat)
			}

			assert.True(t, registered.Flags.UserPresent)
			assert.True(t, registered.Flags.UserVerified)
			assert.Contains(t, registered.Transport, protocol.Internal)

			h.requireOK(h.login(nil))

			loggedIn := h.server.Credentials(username)[0]

			assert.Greater(t, loggedIn.Authenticator.SignCount, registered.Authenticator.SignCount)
			assert.False(t, loggedIn.Authenticator.CloneWarning)
		})
	}
}

func TestBrowser_PasskeyLogin(t *testing.T) {
	h := newHarness(t, newBrowser(t), nil, nil)

	h.server.RegistrationOptions = []webauthn.RegistrationOption{
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()),
	}

	h.requireOK(h.register(nil))

	requireTrue(t, h.server.Credentials(username)[0].Extensions.RK)

	actual := h.passkey()

	h.requireOK(actual)
	assert.Equal(t, username, actual.Result["username"])
}

func TestBrowser_BackupFlags(t *testing.T) {
	testCases := []struct {
		name         string
		haveEligible bool
		haveState    bool
	}{
		{"DeviceBound", false, false},
		{"EligibleNotBackedUp", true, false},
		{"BackedUp", true, true},
	}

	browser := newBrowser(t)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, browser, nil, func(options *proto.WebAuthnVirtualAuthenticatorOptions) {
				options.DefaultBackupEligibility = tc.haveEligible
				options.DefaultBackupState = tc.haveState
			})

			h.requireOK(h.register(nil))

			flags := h.server.Credentials(username)[0].Flags

			assert.Equal(t, tc.haveEligible, flags.BackupEligible)
			assert.Equal(t, tc.haveState, flags.BackupState)

			h.requireOK(h.login(nil))
		})
	}
}

func TestBrowser_Extensions(t *testing.T) {
	testCases := []struct {
		name             string
		haveUV           protocol.UserVerificationRequirement
		haveRegister     webauthn.ExtensionOption
		haveLogin        []webauthn.ExtensionOption
		expectedRegister func(t *testing.T, actual webauthn.CredentialExtensions)
		expectedLogin    func(t *testing.T, actual map[string]any)
	}{
		{
			name:         "PRF",
			haveRegister: webauthn.WithExtensionPRFSupport(),
			haveLogin:    []webauthn.ExtensionOption{webauthn.WithExtensionPRF(protocol.PRFValues{First: []byte("interop-salt")})},
			expectedRegister: func(t *testing.T, actual webauthn.CredentialExtensions) {
				requireTrue(t, actual.PRFEnabled)
			},
			expectedLogin: func(t *testing.T, actual map[string]any) {
				prf, ok := actual["prf"].(map[string]any)
				require.True(t, ok, "no prf output: %v", actual)

				results, ok := prf["results"].(map[string]any)
				require.True(t, ok, "no prf results: %v", actual)
				assert.NotEmpty(t, results["first"])
			},
		},
		{
			name:         "LargeBlob",
			haveRegister: webauthn.WithExtensionLargeBlobSupport(protocol.LargeBlobSupportRequired),
			haveLogin:    []webauthn.ExtensionOption{webauthn.WithExtensionLargeBlobWrite([]byte("interop"))},
			expectedRegister: func(t *testing.T, actual webauthn.CredentialExtensions) {
				requireTrue(t, actual.LargeBlobSupported)
			},
			expectedLogin: func(t *testing.T, actual map[string]any) {
				assert.Equal(t, map[string]any{"written": true}, actual["largeBlob"])
			},
		},
		{
			name:         "CredBlob",
			haveRegister: webauthn.WithExtensionCredBlob([]byte("interop")),
			haveLogin:    []webauthn.ExtensionOption{webauthn.WithExtensionGetCredBlob()},
			expectedRegister: func(t *testing.T, actual webauthn.CredentialExtensions) {
				requireTrue(t, actual.CredBlobSet)
			},
			expectedLogin: func(t *testing.T, actual map[string]any) {
				assert.Equal(t, base64.RawURLEncoding.EncodeToString([]byte("interop")), actual["getCredBlob"])
			},
		},
		{
			// Chromium refuses this policy with a NotSupportedError unless user verification is required.
			name:         "CredProtect",
			haveUV:       protocol.VerificationRequired,
			haveRegister: webauthn.WithExtensionCredentialProtectionPolicy(protocol.CredentialProtectionPolicyUserVerificationRequired, true),
			expectedRegister: func(t *testing.T, actual webauthn.CredentialExtensions) {
				assert.Equal(t, protocol.CredentialProtectionPolicyUserVerificationRequired, actual.CredProtect)
			},
		},
		{
			name:         "MinPinLength",
			haveRegister: webauthn.WithExtensionMinPinLength(),
			expectedRegister: func(t *testing.T, actual webauthn.CredentialExtensions) {
				require.NotNil(t, actual.MinPinLength)
				assert.GreaterOrEqual(t, *actual.MinPinLength, uint(4))
			},
		},
	}

	browser := newBrowser(t)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, browser, nil, func(options *proto.WebAuthnVirtualAuthenticatorOptions) {
				options.Ctap2Version = proto.WebAuthnCtap2VersionCtap21
				options.HasPrf = true
				options.HasLargeBlob = true
				options.HasCredBlob = true
				options.HasMinPinLength = true
			})

			h.server.RegistrationOptions = []webauthn.RegistrationOption{
				webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
					ResidentKey:      protocol.ResidentKeyRequirementRequired,
					UserVerification: tc.haveUV,
				}),
				webauthn.WithExtensions(tc.haveRegister),
			}
			h.server.LoginOptions = []webauthn.LoginOption{webauthn.WithAssertionExtensions(tc.haveLogin...)}

			h.requireOK(h.register(nil))
			tc.expectedRegister(t, h.server.Credentials(username)[0].Extensions)

			actual := h.login(nil)

			h.requireOK(actual)

			if tc.expectedLogin != nil {
				tc.expectedLogin(t, actual.Extensions)
			}
		})
	}
}

func TestBrowser_ExcludedCredential(t *testing.T) {
	h := newHarness(t, newBrowser(t), nil, nil)

	h.requireOK(h.register(nil))

	assert.Equal(t, outcome{Stage: stageClient, Error: "InvalidStateError"}, h.register(nil))
	assert.Len(t, h.server.Credentials(username), 1)
}

func TestBrowser_UserVerification(t *testing.T) {
	testCases := []struct {
		name          string
		have          protocol.UserVerificationRequirement
		haveMutate    map[string]any
		expectedStage string
		expectedInfo  string
	}{
		{"DiscouragedAccepted", protocol.VerificationDiscouraged, nil, "", ""},
		{"RequiredRefusedByClient", protocol.VerificationRequired, nil, stageClient, ""},
		{
			"RequiredBypassedByClientRejected",
			protocol.VerificationRequired,
			map[string]any{"userVerification": "discouraged"},
			stageFinish,
			"User verification required but flag not set by authenticator",
		},
	}

	browser := newBrowser(t)

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, browser, nil, func(options *proto.WebAuthnVirtualAuthenticatorOptions) {
				options.HasUserVerification = false
				options.IsUserVerified = false
				options.HasResidentKey = false
			})

			h.server.RegistrationOptions = []webauthn.RegistrationOption{
				webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationDiscouraged}),
			}
			h.server.LoginOptions = []webauthn.LoginOption{webauthn.WithUserVerification(tc.have)}

			h.requireOK(h.register(nil))
			assert.False(t, h.server.Credentials(username)[0].Flags.UserVerified)

			actual := h.login(tc.haveMutate)

			if tc.expectedStage == "" {
				h.requireOK(actual)

				return
			}

			assert.False(t, actual.OK)
			assert.Equal(t, tc.expectedStage, actual.Stage)

			if tc.expectedInfo != "" {
				h.requireProtocolError(protocol.ErrVerification.Type, tc.expectedInfo)
			}
		})
	}
}

func TestBrowser_RejectsWrongChallenge(t *testing.T) {
	h := newHarness(t, newBrowser(t), nil, nil)

	mutate := map[string]any{"challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}

	actual := h.register(mutate)

	assert.False(t, actual.OK)
	assert.Equal(t, stageFinish, actual.Stage)
	h.requireProtocolError(protocol.ErrVerification.Type, "")
	assert.Empty(t, h.server.Credentials(username))

	h.requireOK(h.register(nil))

	actual = h.login(mutate)

	assert.False(t, actual.OK)
	assert.Equal(t, stageFinish, actual.Stage)
	h.requireProtocolError(protocol.ErrVerification.Type, "")
}

func TestBrowser_RejectsWrongOrigin(t *testing.T) {
	h := newHarness(t, newBrowser(t), func(config *webauthn.Config) {
		config.RPOrigins = []string{"http://localhost:1"}
	}, nil)

	actual := h.register(nil)

	assert.False(t, actual.OK)
	assert.Equal(t, stageFinish, actual.Stage)
	h.requireProtocolError(protocol.ErrVerification.Type, h.origin)
	assert.Empty(t, h.server.Credentials(username))
}

const (
	username = "alice"

	// stageClient and stageFinish are the values of the outcome stage for a ceremony decided by the browser or
	// authenticator, and by the Relying Party, respectively.
	stageClient = "client"
	stageFinish = "finish"

	// envBrowser is the path of the Chromium based browser to test with.
	envBrowser = "INTEROP_BROWSER"

	// envHeaded shows the browser window when it's not empty.
	envHeaded = "INTEROP_HEADED"
)

// outcome is the value every ceremony function of the Relying Party page resolves to.
type outcome struct {
	Stage  string         `json:"stage"`
	OK     bool           `json:"ok"`
	Error  string         `json:"error"`
	Result map[string]any `json:"result"`

	// Extensions is the client extension results the browser returned.
	Extensions map[string]any `json:"extensions"`
}

type harness struct {
	t      *testing.T
	server *rp.Server
	page   *rod.Page
	origin string
}

// newBrowser launches the browser. It never downloads one, as the version rod pins is older than what users run.
func newBrowser(t *testing.T) *rod.Browser {
	t.Helper()

	bin := os.Getenv(envBrowser)

	if bin == "" {
		var ok bool

		if bin, ok = launcher.LookPath(); !ok {
			t.Fatalf("no Chromium based browser found: install one or set %s to the path of one", envBrowser)
		}
	}

	l := launcher.New().Bin(bin).HeadlessNew(os.Getenv(envHeaded) == "").Headless(os.Getenv(envHeaded) == "")

	url, err := l.Launch()
	require.NoError(t, err)

	t.Cleanup(l.Cleanup)
	t.Cleanup(l.Kill)

	browser := rod.New().ControlURL(url)
	require.NoError(t, browser.Connect())

	version, err := browser.Version()
	require.NoError(t, err)

	t.Logf("browser: %s", version.Product)

	return browser
}

// newHarness starts a Relying Party, and opens it in an isolated page which has its own virtual authenticator.
func newHarness(t *testing.T, browser *rod.Browser, configure func(config *webauthn.Config), authenticator func(options *proto.WebAuthnVirtualAuthenticatorOptions)) *harness {
	t.Helper()

	listener, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)

	_, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)

	// The host must be localhost as an IP address is not a valid RP ID.
	h := &harness{t: t, origin: "http://localhost:" + port}

	config := &webauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "go-webauthn interop",
		RPOrigins:     []string{h.origin},
	}

	if configure != nil {
		configure(config)
	}

	h.server, err = rp.New(config)
	require.NoError(t, err)

	ts := httptest.NewUnstartedServer(h.server.Handler())
	require.NoError(t, ts.Listener.Close())
	ts.Listener = listener
	ts.Start()
	t.Cleanup(ts.Close)

	incognito, err := browser.Incognito()
	require.NoError(t, err)

	page, err := incognito.Page(proto.TargetCreateTarget{})
	require.NoError(t, err)

	t.Cleanup(func() { _ = page.Close() })

	h.page = page.Timeout(30 * time.Second)

	require.NoError(t, proto.WebAuthnEnable{}.Call(h.page))

	options := &proto.WebAuthnVirtualAuthenticatorOptions{
		Protocol:                    proto.WebAuthnAuthenticatorProtocolCtap2,
		Transport:                   proto.WebAuthnAuthenticatorTransportInternal,
		HasResidentKey:              true,
		HasUserVerification:         true,
		IsUserVerified:              true,
		AutomaticPresenceSimulation: true,
	}

	if authenticator != nil {
		authenticator(options)
	}

	_, err = proto.WebAuthnAddVirtualAuthenticator{Options: options}.Call(h.page)
	require.NoError(t, err)

	require.NoError(t, h.page.Navigate(h.origin))
	require.NoError(t, h.page.WaitLoad())

	return h
}

func (h *harness) register(mutate map[string]any) outcome {
	h.t.Helper()

	return h.eval(`(username, mutate) => register(username, mutate ?? {})`, username, mutate)
}

func (h *harness) login(mutate map[string]any) outcome {
	h.t.Helper()

	return h.eval(`(username, mutate) => login(username, mutate ?? {})`, username, mutate)
}

func (h *harness) passkey() outcome {
	h.t.Helper()

	return h.eval(`() => passkey()`)
}

func (h *harness) eval(js string, args ...any) (out outcome) {
	h.t.Helper()

	res, err := h.page.Evaluate(rod.Eval(js, args...).ByPromise().ByUser())
	require.NoError(h.t, err)
	require.NoError(h.t, res.Value.Unmarshal(&out))

	return out
}

func (h *harness) requireOK(actual outcome) {
	h.t.Helper()

	require.NoError(h.t, h.server.Err())
	require.True(h.t, actual.OK, "failed at stage %q: %s", actual.Stage, actual.Error)
}

func (h *harness) requireProtocolError(expectedType, expectedInfo string) {
	h.t.Helper()

	var e *protocol.Error

	require.True(h.t, errors.As(h.server.Err(), &e), "unexpected error: %v", h.server.Err())
	assert.Equal(h.t, expectedType, e.Type)
	assert.Contains(h.t, e.DevInfo, expectedInfo)
}

func requireTrue(t *testing.T, actual *bool) {
	t.Helper()

	require.NotNil(t, actual)
	assert.True(t, *actual)
}

func keyAlgorithm(t *testing.T, key any) int64 {
	t.Helper()

	switch k := key.(type) {
	case webauthncose.EC2PublicKeyData:
		return k.Algorithm
	case webauthncose.RSAPublicKeyData:
		return k.Algorithm
	case webauthncose.OKPPublicKeyData:
		return k.Algorithm
	default:
		t.Fatalf("unexpected key type %T", key)

		return 0
	}
}
