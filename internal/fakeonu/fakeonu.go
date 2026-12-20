// Package fakeonu provides an in-process fake ZTE ONU for end-to-end tests: the
// webFac HTTP endpoints, the factory-mode key derivation and a telnet listener
// that accepts or rejects the temporary credentials the flow hands out.
package fakeonu

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/septrum101/zteOnu/app/crypto"
	"github.com/septrum101/zteOnu/app/factory"
)

const (
	// DefaultTelnetUser and DefaultTelnetPass are the temporary credentials the
	// fake device returns from FactoryMode.gch unless overridden in Options.
	DefaultTelnetUser = "telecom"
	DefaultTelnetPass = "temp1234"
)

// Options configures the fake device.
type Options struct {
	// Version is the webFac protocol version the device negotiates.
	Version uint8
	// ServerRand is the device rand for V2/V3/M key derivation.
	ServerRand int
	// SqReply is the body returned for SendSq.gch?rand=... (empty for V1,
	// "newrand=N" for V2, "re_rand=N&M&<mac>" for V3, "mipsrand=N" for M).
	SqReply []byte
	// AuthRejects is how many CheckLoginAuth requests to answer with 401
	// before accepting one.
	AuthRejects int
	// TelnetReject makes the telnet listener reject the temporary credentials
	// after the HTTP flow has succeeded, to exercise telnet error propagation.
	TelnetReject bool
	// TelnetUser / TelnetPass override the temporary credentials.
	TelnetUser string
	TelnetPass string
}

// Device is a running fake ONU.
type Device struct {
	opts   Options
	server *httptest.Server
	telnet net.Listener

	mu          sync.Mutex
	clientRand  int
	authRejects int
	cmds        []string
}

// Start launches the fake HTTP server and telnet listener on loopback.
func Start(opts Options) (*Device, error) {
	if opts.TelnetUser == "" {
		opts.TelnetUser = DefaultTelnetUser
	}
	if opts.TelnetPass == "" {
		opts.TelnetPass = DefaultTelnetPass
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	d := &Device{opts: opts, telnet: ln, authRejects: opts.AuthRejects}
	d.server = httptest.NewServer(http.HandlerFunc(d.serveHTTP))
	go d.acceptTelnet()
	return d, nil
}

// Close stops the HTTP server and telnet listener.
func (d *Device) Close() {
	d.server.Close()
	_ = d.telnet.Close()
}

// HTTPPort is the port of the fake webFac HTTP server.
func (d *Device) HTTPPort() int {
	u, err := url.Parse(d.server.URL)
	if err != nil {
		return 0
	}
	p, _ := strconv.Atoi(u.Port())
	return p
}

// TelnetPort is the port of the fake factory telnet listener.
func (d *Device) TelnetPort() int {
	return d.telnet.Addr().(*net.TCPAddr).Port
}

// Commands returns a copy of the decrypted webFacEntry commands the device has
// received so far.
func (d *Device) Commands() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.cmds...)
}

func (d *Device) serveHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodGet:
		// Wake-up request of the reset step.
	case bytes.Equal(body, []byte("SendSq.gch")):
		w.WriteHeader(http.StatusBadRequest) // reset drops the stale session
	case bytes.HasPrefix(body, []byte("RequestFactoryMode.gch")):
	case bytes.HasPrefix(body, []byte("SendSq.gch?rand=")):
		rand, _ := strconv.Atoi(strings.TrimSpace(string(bytes.TrimPrefix(body, []byte("SendSq.gch?rand=")))))
		d.mu.Lock()
		d.clientRand = rand
		d.mu.Unlock()
		_, _ = w.Write(d.opts.SqReply)
	default:
		key, err := deriveKey(d.opts.Version, d.currentRand(), d.opts.ServerRand)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		dec, err := crypto.ECBDecrypt(body, key)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cmd := string(dec)
		d.mu.Lock()
		d.cmds = append(d.cmds, cmd)
		d.mu.Unlock()

		switch {
		case strings.HasPrefix(cmd, "SendInfo.gch"):
			// A device answers 200 with an empty body.
		case strings.HasPrefix(cmd, "CheckLoginAuth.gch"):
			d.mu.Lock()
			reject := d.authRejects > 0
			if reject {
				d.authRejects--
			}
			d.mu.Unlock()
			if reject {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			writeEncrypted(w, "ok", key)
		case strings.HasPrefix(cmd, "FactoryMode.gch"):
			writeEncrypted(w, "FactoryModeAuth.gch?user="+d.opts.TelnetUser+"&pass="+d.opts.TelnetPass, key)
		default:
			writeEncrypted(w, "ok", key)
		}
	}
}

func (d *Device) currentRand() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.clientRand
}

// deriveKey mirrors the tool's session-key derivation. It is repeated here so
// the fake stays independent of the package's unexported helpers.
func deriveKey(version uint8, r, newR int) ([]byte, error) {
	var pool []byte
	switch version {
	case factory.VersionV1:
		pool = factory.AesKeyPool
	case factory.VersionV2:
		pool = factory.AesKeyPoolNew
	case factory.VersionV3:
		pool = factory.AesKeyPool2025
	case factory.VersionM:
		pool = factory.AesKeyPoolM
	default:
		return nil, fmt.Errorf("unknown protocol version %d", version)
	}
	idx := r
	if version != factory.VersionV1 {
		if r < 0 || r > 59 || newR < 0 || newR > 59 {
			return nil, fmt.Errorf("V%d rands out of range: r=%d, newR=%d", version, r, newR)
		}
		idx = ((0x1000193*r)&0x3F ^ newR) % 60
	}
	if idx < 0 || idx+24 > len(pool) {
		return nil, fmt.Errorf("V%d rand out of range: %d", version, r)
	}
	key := make([]byte, 24)
	for i := range key {
		key[i] = pool[idx+i] ^ 0xA5
	}
	return key, nil
}

func writeEncrypted(w http.ResponseWriter, plain string, key []byte) {
	enc, err := crypto.ECBEncrypt([]byte(plain), key)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(enc)
}

func (d *Device) acceptTelnet() {
	for {
		conn, err := d.telnet.Accept()
		if err != nil {
			return
		}
		go d.serveTelnet(conn)
	}
}

func (d *Device) serveTelnet(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	if _, err := c.Write([]byte("Login: ")); err != nil {
		return
	}
	user, err := readLine(r)
	if err != nil {
		return
	}
	if _, err := c.Write([]byte("Password: ")); err != nil {
		return
	}
	pass, err := readLine(r)
	if err != nil {
		return
	}
	if d.opts.TelnetReject || user != d.opts.TelnetUser || pass != d.opts.TelnetPass {
		_, _ = c.Write([]byte("Access denied\r\n"))
		return
	}
	if _, err := c.Write([]byte("# ")); err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, r)
}

func readLine(r *bufio.Reader) (string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}
