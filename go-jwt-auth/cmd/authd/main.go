// Command authd runs the example auth service (in-memory store).
package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/nidhalom/go-jwt-auth/internal/auth"
	"github.com/nidhalom/go-jwt-auth/internal/httpapi"
	"github.com/nidhalom/go-jwt-auth/jwt"
)

func main() {
	addr := flag.String("addr", ":8080", "listen address")
	flag.Parse()

	secret := os.Getenv("JWT_SECRET")
	if secret == "" {
		log.Fatal("JWT_SECRET is required (at least 32 bytes), e.g. export JWT_SECRET=$(openssl rand -hex 32)")
	}
	signer, err := jwt.NewSigner([]byte(secret))
	if err != nil {
		log.Fatal(err)
	}
	svc, err := auth.NewService(auth.Config{Signer: signer, Store: auth.NewMemoryStore(), Issuer: "go-jwt-auth"})
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, Handler: httpapi.New(svc, signer), ReadHeaderTimeout: 5 * time.Second}
	log.Printf("listening on %s", *addr)
	log.Fatal(srv.ListenAndServe())
}
