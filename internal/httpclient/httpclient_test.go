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

// Ported from external-secrets-operator (providers/v1/selectel/common/http_test.go, Apache-2.0).

package httpclient

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func serverCAPEM(server *httptest.Server) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}

func TestNewHasTimeout(t *testing.T) {
	client, err := New(nil)
	require.NoError(t, err)
	assert.Equal(t, 5*time.Second, client.Timeout)
}

func TestNewTrustsCustomCA(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	client, err := New(serverCAPEM(server))
	require.NoError(t, err)
	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestNewRejectsUnknownCAWithoutBundle(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)

	client, err := New(nil)
	require.NoError(t, err)
	resp, err := client.Get(server.URL) //nolint:bodyclose // the request fails, there is no body
	require.ErrorContains(t, err, "certificate")
	require.Nil(t, resp)
}

func TestNewInvalidBundle(t *testing.T) {
	client, err := New([]byte("not pem"))
	require.ErrorIs(t, err, ErrInvalidCABundle)
	assert.Nil(t, client)
}

func TestNewTalksToH2Server(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("hello"))
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)

	client, err := New(serverCAPEM(server))
	require.NoError(t, err)
	resp, err := client.Get(server.URL)
	require.NoError(t, err)
	t.Cleanup(func() { _ = resp.Body.Close() })
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "hello", string(body))
}

// stallingProxy forwards TCP connections to target. After stall the connections opened so far
// stay open but carry nothing, as when a NAT or load balancer silently forgets them.
type stallingProxy struct {
	listener net.Listener
	accepted atomic.Int32
	stalled  atomic.Int32 // connections numbered up to this one are silenced
}

func newStallingProxy(t *testing.T, target string) *stallingProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	p := &stallingProxy{listener: listener}

	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		for _, conn := range conns {
			_ = conn.Close()
		}
		mu.Unlock()
		wg.Wait()
	})

	forward := func(dst, src net.Conn, id int32) {
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 && id > p.stalled.Load() {
				_, _ = dst.Write(buf[:n])
			}
			if err != nil {
				_ = dst.Close()
				return
			}
		}
	}
	wg.Go(func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, client, server)
			mu.Unlock()
			id := p.accepted.Add(1)
			wg.Go(func() { forward(server, client, id) })
			wg.Go(func() { forward(client, server, id) })
		}
	})
	return p
}

func (p *stallingProxy) url() string { return "https://" + p.listener.Addr().String() }

func (p *stallingProxy) stall() { p.stalled.Store(p.accepted.Load()) }

func TestNewDropsStalledH2Connection(t *testing.T) {
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	proxy := newStallingProxy(t, server.Listener.Addr().String())

	client, err := New(serverCAPEM(server))
	require.NoError(t, err)
	t.Cleanup(client.CloseIdleConnections)
	get := func() error {
		resp, err := client.Get(proxy.url())
		if err != nil {
			return err
		}
		defer func() { _ = resp.Body.Close() }()
		assert.Equal(t, 2, resp.ProtoMajor)
		_, err = io.Copy(io.Discard, resp.Body)
		return err
	}

	require.NoError(t, get())
	proxy.stall()
	require.Error(t, get())
	require.NoError(t, get())
	assert.Equal(t, int32(2), proxy.accepted.Load())
}

// bundleVariant returns a valid bundle that differs from other variants of the same certificate.
func bundleVariant(ca []byte, n int) []byte {
	return append([]byte(strings.Repeat("\n", n)), ca...)
}

func TestCacheReusesConnectionForSameBundle(t *testing.T) {
	var conns atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	ca := serverCAPEM(server)

	cache := NewCache()
	for range 3 {
		// A new slice each time, as every mount request parses its own parameters.
		client, err := cache.Client(append([]byte(nil), ca...))
		require.NoError(t, err)
		assert.Equal(t, Timeout, client.Timeout)
		resp, err := client.Get(server.URL)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	assert.Equal(t, int32(1), conns.Load())
}

func TestCacheSeparatesBundles(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	ca := serverCAPEM(server)
	cache := NewCache()

	system, err := cache.Client(nil)
	require.NoError(t, err)
	empty, err := cache.Client([]byte{})
	require.NoError(t, err)
	custom, err := cache.Client(ca)
	require.NoError(t, err)
	other, err := cache.Client(bundleVariant(ca, 1))
	require.NoError(t, err)

	assert.Same(t, system, empty)
	assert.NotSame(t, system, custom)
	assert.NotSame(t, custom, other)
}

func TestCacheRejectsInvalidBundleEveryTime(t *testing.T) {
	cache := NewCache()
	for range 2 {
		client, err := cache.Client([]byte("not pem"))
		require.ErrorIs(t, err, ErrInvalidCABundle)
		assert.Nil(t, client)
	}
	assert.Empty(t, cache.clients)
}

func TestCacheIsBounded(t *testing.T) {
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	ca := serverCAPEM(server)
	cache := NewCache()

	for n := range maxClients * 3 {
		client, err := cache.Client(bundleVariant(ca, n))
		require.NoError(t, err)
		again, err := cache.Client(bundleVariant(ca, n))
		require.NoError(t, err)
		assert.Same(t, client, again)
	}
	assert.Len(t, cache.clients, maxClients)
}

func TestCacheConcurrentUse(t *testing.T) {
	cache := NewCache()
	clients := make([]*http.Client, 20)
	var wg sync.WaitGroup
	for i := range clients {
		wg.Go(func() {
			client, err := cache.Client(nil)
			assert.NoError(t, err)
			clients[i] = client
		})
	}
	wg.Wait()
	for _, client := range clients {
		assert.Same(t, clients[0], client)
	}
}
