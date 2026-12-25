// Command rp serves the interoperability Relying Party on localhost for testing by hand with a real browser and
// authenticator.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/interop/rp"
	"github.com/go-webauthn/webauthn/webauthn"
)

func main() {
	port := flag.String("port", "8080", "port to listen on")

	flag.Parse()

	origin := "http://localhost:" + *port

	server, err := rp.New(&webauthn.Config{
		RPID:          "localhost",
		RPDisplayName: "go-webauthn interop",
		RPOrigins:     []string{origin},
	})
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("open %s", origin)

	s := &http.Server{
		Addr:              net.JoinHostPort("localhost", *port),
		Handler:           server.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	log.Fatal(s.ListenAndServe())
}
