package main

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"

	"github.com/google/uuid"
)

/*
#cgo pkg-config: openssl
#include <openssl/opensslv.h>
#include <openssl/crypto.h>
*/
import "C"

func main() {
	fmt.Printf("OpenSSL version (via CGO): %s\n", C.GoString(C.OpenSSL_version(0)))
	fmt.Printf("Random UUID: %s\n", uuid.New().String())

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := client.Get("https://example.com")
	if err != nil {
		fmt.Fprintf(os.Stderr, "HTTP request failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	fmt.Printf("HTTPS status: %s\n", resp.Status)
}
