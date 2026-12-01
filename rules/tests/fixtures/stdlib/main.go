// Calls the standard library packages the network, crypto, file and process
// rules look for, each from main. It is built for the rule tests and never
// run.
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
)

func main() {
	if len(os.Args) < 2 {
		return
	}
	switch os.Args[1] {
	case "serve":
		http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })
		fmt.Println(http.ListenAndServe("127.0.0.1:8080", nil))
	case "get":
		resp, err := http.Get("https://example.com/")
		if err == nil {
			resp.Body.Close()
		}
	case "dns":
		fmt.Println(net.LookupHost("example.com"))
	case "tcp":
		conn, err := net.Dial("tcp", "127.0.0.1:9")
		if err == nil {
			conn.Close()
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			ln.Close()
		}
	case "udp":
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err == nil {
			conn.Close()
		}
	case "tls":
		conn, err := tls.Dial("tcp", "example.com:443", &tls.Config{})
		if err == nil {
			conn.Close()
		}
	case "x509":
		data, _ := os.ReadFile(os.Args[2])
		fmt.Println(x509.ParseCertificate(data))
	case "rsa":
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err == nil {
			digest := sha256.Sum256([]byte("x"))
			fmt.Println(rsa.SignPKCS1v15(rand.Reader, key, 0, digest[:]))
		}
	case "ecdsa":
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err == nil {
			digest := sha256.Sum256([]byte("x"))
			fmt.Println(ecdsa.SignASN1(rand.Reader, key, digest[:]))
		}
	case "aes":
		block, err := aes.NewCipher(make([]byte, 32))
		if err == nil {
			aead, _ := cipher.NewGCM(block)
			fmt.Println(aead.Seal(nil, make([]byte, aead.NonceSize()), []byte("x"), nil))
		}
	case "json":
		out, _ := json.Marshal(map[string]int{"a": 1})
		fmt.Println(string(out))
	case "file":
		fmt.Println(os.WriteFile(os.Args[2], []byte("x"), 0o600))
	case "walk":
		filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
			fmt.Println(path)
			return err
		})
	case "exec":
		fmt.Println(exec.LookPath("true"))
		fmt.Println(exec.Command("true").Run())
	case "shell":
		conn, err := net.Dial("tcp", "127.0.0.1:9")
		if err == nil {
			conn.Close()
		}
		fmt.Println(exec.Command("/bin/sh", "-c", "true").Run())
	case "signal":
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt)
		<-ch
	}
}
