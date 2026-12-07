// Test-only TLS 1.3 server for test_pq_kex (CONTRACT.md §6.2 required tests 1 and 2).
//
// Built at test time by the build_pq_tls_server CTest fixture, only when a Go >= 1.24
// toolchain is found; Go's crypto/tls implements X25519MLKEM768 from 1.24, so this
// server is a hybrid-only peer whatever OpenSSL the SDK itself links. The certificate
// and key are the gen_pki fixture's, generated at build time; none is committed.
//
// Usage: pq_tls_server -group hybrid|x25519 -cert server.crt -key server.key
//
// Listens on 127.0.0.1 on an ephemeral port, prints "PORT <n>" on stdout, then serves
// exactly one connection: a completed handshake gets one HTTP 200 answer. It exits
// after that connection, or after 15 seconds if no client ever connects.
package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	group := flag.String("group", "hybrid", "hybrid (X25519MLKEM768 only) or x25519 (X25519 only)")
	certFile := flag.String("cert", "", "server certificate (PEM)")
	keyFile := flag.String("key", "", "server private key (PEM)")
	flag.Parse()

	var curves []tls.CurveID
	switch *group {
	case "hybrid":
		curves = []tls.CurveID{tls.X25519MLKEM768}
	case "x25519":
		curves = []tls.CurveID{tls.X25519}
	default:
		fmt.Fprintln(os.Stderr, "unknown -group", *group)
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load key pair:", err)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(2)
	}
	fmt.Printf("PORT %d\n", ln.Addr().(*net.TCPAddr).Port)
	os.Stdout.Sync()

	go func() {
		time.Sleep(15 * time.Second)
		os.Exit(3)
	}()

	raw, err := ln.Accept()
	if err != nil {
		os.Exit(3)
	}
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	conn := tls.Server(raw, &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: curves,
		Certificates:     []tls.Certificate{cert},
	})
	if err := conn.Handshake(); err != nil {
		fmt.Fprintln(os.Stderr, "handshake:", err)
		conn.Close()
		os.Exit(1)
	}
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil || line == "\r\n" || line == "\n" {
			break
		}
	}
	body := `{"keys":[]}`
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	conn.Close()
}
