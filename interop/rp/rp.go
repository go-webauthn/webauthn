// Package rp implements a minimal in-memory Relying Party used for interoperability testing. It must not be used as a
// basis for a production Relying Party.
package rp

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// headerSession conveys the session identifier in both directions. A cookie is not used because not every browser accepts
// one with the Secure attribute from a plain HTTP localhost origin.
const headerSession = "X-Interop-Session"

//go:embed index.html
var index []byte

// User is an in-memory [webauthn.User].
type User struct {
	ID          []byte
	Name        string
	Credentials []webauthn.Credential
}

// WebAuthnID implements [webauthn.User].
func (u *User) WebAuthnID() []byte { return u.ID }

// WebAuthnName implements [webauthn.User].
func (u *User) WebAuthnName() string { return u.Name }

// WebAuthnDisplayName implements [webauthn.User].
func (u *User) WebAuthnDisplayName() string { return u.Name }

// WebAuthnCredentials implements [webauthn.User].
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// Server is the Relying Party. The option fields must not be changed while requests are being served.
type Server struct {
	// RegistrationOptions are applied to every registration ceremony.
	RegistrationOptions []webauthn.RegistrationOption

	// LoginOptions are applied to every login ceremony.
	LoginOptions []webauthn.LoginOption

	w *webauthn.WebAuthn

	mu       sync.Mutex
	users    map[string]*User
	sessions map[string]*webauthn.SessionData
	err      error
}

// New creates a [Server] from a [webauthn.Config].
func New(config *webauthn.Config) (server *Server, err error) {
	server = &Server{users: map[string]*User{}, sessions: map[string]*webauthn.SessionData{}}

	if server.w, err = webauthn.New(config); err != nil {
		return nil, err
	}

	return server, nil
}

// Credentials returns a copy of the credentials stored for a user.
func (s *Server) Credentials(name string) []webauthn.Credential {
	s.mu.Lock()
	defer s.mu.Unlock()

	if user, ok := s.users[name]; ok {
		return append([]webauthn.Credential(nil), user.Credentials...)
	}

	return nil
}

// Err returns the error of the most recent ceremony step, or nil if it succeeded.
func (s *Server) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.err
}

// Handler returns the HTTP handler for the Relying Party.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(index)
	})

	mux.HandleFunc("POST /register/begin", s.handle(s.beginRegistration))
	mux.HandleFunc("POST /register/finish", s.handle(s.finishRegistration))
	mux.HandleFunc("POST /login/begin", s.handle(s.beginLogin))
	mux.HandleFunc("POST /login/finish", s.handle(s.finishLogin))
	mux.HandleFunc("POST /passkey/begin", s.handle(s.beginPasskey))
	mux.HandleFunc("POST /passkey/finish", s.handle(s.finishPasskey))

	return mux
}

func (s *Server) handle(step func(w http.ResponseWriter, r *http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()

		body, err := step(w, r)

		s.err = err

		status := http.StatusOK

		if err != nil {
			status = http.StatusBadRequest

			failure := map[string]string{"error": err.Error()}

			var e *protocol.Error

			if errors.As(err, &e) {
				failure["type"], failure["info"] = e.Type, e.DevInfo
			}

			body = failure
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)

		_ = json.NewEncoder(w).Encode(body)
	}
}

func (s *Server) beginRegistration(w http.ResponseWriter, r *http.Request) (any, error) {
	name := r.URL.Query().Get("username")
	if name == "" {
		return nil, errors.New("username is required")
	}

	user, ok := s.users[name]
	if !ok {
		user = &User{ID: []byte(rand.Text()), Name: name}
		s.users[name] = user
	}

	opts := []webauthn.RegistrationOption{
		webauthn.WithExclusions(webauthn.Credentials(user.Credentials).CredentialDescriptors()),
	}

	if requirement := r.URL.Query().Get("residentKey"); requirement != "" {
		opts = append(opts, webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirement(requirement)))
	}

	creation, session, err := s.w.BeginRegistration(user, append(opts, s.RegistrationOptions...)...)
	if err != nil {
		return nil, err
	}

	s.save(w, session)

	return creation, nil
}

func (s *Server) finishRegistration(_ http.ResponseWriter, r *http.Request) (any, error) {
	user, session, err := s.load(r)
	if err != nil {
		return nil, err
	}

	credential, err := s.w.FinishRegistration(user, *session, r)
	if err != nil {
		return nil, err
	}

	user.Credentials = append(user.Credentials, *credential)

	return credential, nil
}

func (s *Server) beginLogin(w http.ResponseWriter, r *http.Request) (any, error) {
	user, ok := s.users[r.URL.Query().Get("username")]
	if !ok {
		return nil, errors.New("unknown user")
	}

	assertion, session, err := s.w.BeginLogin(user, s.LoginOptions...)
	if err != nil {
		return nil, err
	}

	s.save(w, session)

	return assertion, nil
}

func (s *Server) finishLogin(_ http.ResponseWriter, r *http.Request) (any, error) {
	user, session, err := s.load(r)
	if err != nil {
		return nil, err
	}

	credential, err := s.w.FinishLogin(user, *session, r)
	if err != nil {
		return nil, err
	}

	user.update(credential)

	return credential, nil
}

func (s *Server) beginPasskey(w http.ResponseWriter, _ *http.Request) (any, error) {
	assertion, session, err := s.w.BeginDiscoverableLogin(s.LoginOptions...)
	if err != nil {
		return nil, err
	}

	s.save(w, session)

	return assertion, nil
}

func (s *Server) finishPasskey(_ http.ResponseWriter, r *http.Request) (any, error) {
	session, err := s.take(r)
	if err != nil {
		return nil, err
	}

	found, credential, err := s.w.FinishPasskeyLogin(func(_, userHandle []byte) (webauthn.User, error) {
		for _, user := range s.users {
			if bytes.Equal(user.ID, userHandle) {
				return user, nil
			}
		}

		return nil, errors.New("unknown user handle")
	}, *session, r)
	if err != nil {
		return nil, err
	}

	found.(*User).update(credential)

	return map[string]any{"username": found.WebAuthnName(), "credential": credential}, nil
}

func (s *Server) save(w http.ResponseWriter, session *webauthn.SessionData) {
	id := rand.Text()

	s.sessions[id] = session

	w.Header().Set(headerSession, id)
}

// take returns the session of a request and removes it, as a challenge must only ever be used once.
func (s *Server) take(r *http.Request) (*webauthn.SessionData, error) {
	id := r.Header.Get(headerSession)

	session, ok := s.sessions[id]
	if !ok {
		return nil, errors.New("unknown session")
	}

	delete(s.sessions, id)

	return session, nil
}

func (s *Server) load(r *http.Request) (*User, *webauthn.SessionData, error) {
	session, err := s.take(r)
	if err != nil {
		return nil, nil, err
	}

	user, ok := s.users[r.URL.Query().Get("username")]
	if !ok {
		return nil, nil, errors.New("unknown user")
	}

	return user, session, nil
}

func (u *User) update(credential *webauthn.Credential) {
	for i := range u.Credentials {
		if bytes.Equal(u.Credentials[i].ID, credential.ID) {
			u.Credentials[i] = *credential
		}
	}
}
