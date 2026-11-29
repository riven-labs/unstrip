// beacon has the shape of the program an outside review compared unstrip and
// GoReSym on: an interface with a pointer-receiver and a value-receiver
// implementation, a type whose methods are reached only by direct calls,
// goroutines, closures, a generic function, net/http, AES-GCM and JSON. It is
// built, never run against a network.
package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Transport interface {
	Send(ctx context.Context, payload []byte) error
	Name() string
}

type httpTransport struct {
	client *http.Client
	url    string
}

func (t *httpTransport) Send(ctx context.Context, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := t.client.Do(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (t *httpTransport) Name() string { return "http:" + t.url }

type dnsTransport struct {
	domain string
	server string
}

func (t dnsTransport) Send(ctx context.Context, payload []byte) error {
	var resolver net.Resolver
	label := fmt.Sprintf("%x.%s", payload[:min(len(payload), 31)], t.domain)
	_, err := resolver.LookupHost(ctx, label)
	return err
}

func (t dnsTransport) Name() string { return "dns:" + t.domain + "@" + t.server }

type Beacon struct {
	ID         string        `json:"id"`
	Interval   time.Duration `json:"interval"`
	transports []Transport
	aead       cipher.AEAD
	mu         sync.Mutex
	sent       int
}

type checkin struct {
	ID    string   `json:"id"`
	Host  string   `json:"host"`
	Sent  int      `json:"sent"`
	Names []string `json:"transports"`
}

func (b *Beacon) Run(ctx context.Context, rounds int) error {
	host, _ := os.Hostname()
	var wg sync.WaitGroup
	errs := make(chan error, len(b.transports)*rounds)
	for round := 0; round < rounds; round++ {
		names := MapSlice(b.transports, func(t Transport) string { return t.Name() })
		msg, err := json.Marshal(checkin{ID: b.ID, Host: host, Sent: b.sent, Names: names})
		if err != nil {
			return err
		}
		sealed, err := b.seal(msg)
		if err != nil {
			return err
		}
		for _, t := range b.transports {
			wg.Add(1)
			go func(t Transport) {
				defer wg.Done()
				if err := t.Send(ctx, sealed); err != nil {
					errs <- fmt.Errorf("%s: %w", t.Name(), err)
					return
				}
				b.mu.Lock()
				b.sent++
				b.mu.Unlock()
			}(t)
		}
		wg.Wait()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(b.Interval):
		}
	}
	close(errs)
	for err := range errs {
		return err
	}
	return nil
}

func (b *Beacon) seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plain, nil), nil
}

func deriveKey(secret string, salt []byte) []byte {
	h := sha256.New()
	h.Write([]byte(secret))
	h.Write(salt)
	return h.Sum(nil)
}

func MapSlice[T, U any](s []T, f func(T) U) []U {
	out := make([]U, 0, len(s))
	for _, v := range s {
		out = append(out, f(v))
	}
	return out
}

func main() {
	block, err := aes.NewCipher(deriveKey(strings.Join(os.Args, " "), []byte("beacon")))
	if err != nil {
		panic(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	b := &Beacon{
		ID:       "b-01",
		Interval: 2 * time.Second,
		aead:     aead,
		transports: []Transport{
			&httpTransport{client: &http.Client{Timeout: 5 * time.Second}, url: "http://127.0.0.1:9/c"},
			dnsTransport{domain: "example.invalid", server: "127.0.0.1:53"},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := b.Run(ctx, len(os.Args)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
