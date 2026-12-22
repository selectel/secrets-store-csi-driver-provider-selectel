/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package httpclient builds the HTTP client for Keystone and Selectel API calls.
//
// Ported from external-secrets-operator (providers/v1/selectel/common/http.go, Apache-2.0).
package httpclient

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Timeout bounds every Keystone and Selectel API call, so an unresponsive endpoint
// cannot hang a mount request.
const Timeout = 5 * time.Second

// ErrInvalidCABundle is returned when a non-empty caBundle holds no PEM certificate.
var ErrInvalidCABundle = errors.New("caBundle contains no valid PEM certificates")

// New builds the HTTP client. A non-empty caBundle replaces the system roots.
func New(caBundle []byte) (*http.Client, error) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, fmt.Errorf("failed to build HTTP transport: unexpected default transport %T", http.DefaultTransport)
	}
	transport := defaultTransport.Clone()
	// A request timeout does not close an HTTP/2 connection, so a silently dropped one would fail
	// every later request. Pings close it; their sum stays below Timeout.
	transport.HTTP2 = &http.HTTP2Config{SendPingTimeout: 2 * time.Second, PingTimeout: 2 * time.Second}
	if len(caBundle) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBundle) {
			return nil, ErrInvalidCABundle
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport, Timeout: Timeout}, nil
}

// maxClients bounds the cache: every distinct caBundle has its own client, and bundles change
// over the life of the process, e.g. on CA rotation.
const maxClients = 16

// Cache reuses one client, and so its connections, per caBundle. It is safe for concurrent use.
type Cache struct {
	mu      sync.Mutex
	clients map[[sha256.Size]byte]*http.Client // keyed by the hash of caBundle
}

// NewCache creates an empty Cache.
func NewCache() *Cache {
	return &Cache{clients: map[[sha256.Size]byte]*http.Client{}}
}

// Client returns the client of caBundle, building it with New on first use.
func (c *Cache) Client(caBundle []byte) (*http.Client, error) {
	key := sha256.Sum256(caBundle)
	c.mu.Lock()
	defer c.mu.Unlock()
	if client, ok := c.clients[key]; ok {
		return client, nil
	}
	client, err := New(caBundle)
	if err != nil {
		return nil, err
	}
	if len(c.clients) >= maxClients {
		// Drop an arbitrary entry. Requests already using it are not interrupted.
		for old, evicted := range c.clients {
			evicted.CloseIdleConnections()
			delete(c.clients, old)
			break
		}
	}
	c.clients[key] = client
	return client, nil
}
