package telnet

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFilterTelnet(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want string
	}{
		{"plain", []byte("Login: "), "Login: "},
		{"iac command", []byte{0xFF, 0xFD, 0x01, 'x'}, "x"},
		{"iac escaped", []byte{0xFF, 0xFF, 'y'}, "\xffy"},
		{"subnegotiation", []byte{0xFF, 0xFA, 1, 2, 3, 0xFF, 0xF0, 'z'}, "z"},
		{"truncated iac", []byte{'a', 0xFF}, "a"},
		{"truncated subnegotiation", []byte{'a', 0xFF, 0xFA, 1, 2}, "a"},
	}
	for _, c := range cases {
		if got := filterTelnet(c.in); got != c.want {
			t.Errorf("%s: filterTelnet(%v) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}

func TestWaitForPrompt(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		c2.Write([]byte{0xFF, 0xFD, 0x01}) // IAC WILL Echo
		c2.Write([]byte("Welcome!\r\nSC_1"))
		time.Sleep(50 * time.Millisecond)
		c2.Write([]byte(".0# "))
	}()

	tl := &Telnet{Conn: c1}
	if err := tl.waitFor(2*time.Second, shellPrompts...); err != nil {
		t.Fatalf("waitFor: %v", err)
	}
}

func TestWaitForClose(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		c2.Write([]byte("saving..\r\n")) // some final output before the drop
		time.Sleep(50 * time.Millisecond)
		c2.Close() // device closes the connection
	}()

	tl := &Telnet{Conn: c1}
	if err := tl.waitForClose(2 * time.Second); err != nil {
		t.Fatalf("waitForClose: %v", err)
	}
}

func TestWaitForCloseTimeout(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		c2.Write([]byte("no shutdown yet\r\n"))
		time.Sleep(2 * time.Second)
	}()

	tl := &Telnet{Conn: c1}
	start := time.Now()
	err := tl.waitForClose(300 * time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.HasPrefix(err.Error(), "device did not close") {
		t.Fatalf("expected timeout error, got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waitForClose returned late: %v", elapsed)
	}
}

func TestParseTelnetdPID(t *testing.T) {
	const show = `Name             APPID  pid   inst  StartedbyName    State    EchoMsg 
plugagent        172    3637  0     cspd_misc        1        1       
telnetd          61     4102  0     cspd_misc        1        1       
tr069d           168    2205  0     cspd_misc        1        1       
cspd             1      1627  0     pc               1        1       
`
	if got, err := parseTelnetdPID(show); err != nil || got != 4102 {
		t.Fatalf("parseTelnetdPID = %d, %v; want 4102, nil", got, err)
	}
}

func TestParseTelnetdPIDNotFound(t *testing.T) {
	if _, err := parseTelnetdPID("dnsmasq          0      3092  0     dns_mgr          1        1\n"); err == nil {
		t.Fatal("expected error for output without telnetd, got nil")
	}
}

func TestWaitForTimeout(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	go func() {
		c2.Write([]byte("Login: ")) // a prompt that never matches
		time.Sleep(2 * time.Second)
	}()

	tl := &Telnet{Conn: c1}
	start := time.Now()
	err := tl.waitFor(300*time.Millisecond, shellPrompts...)
	if err == nil {
		t.Fatal("expected timeout error, got nil")
	}
	if !strings.HasPrefix(err.Error(), "timeout") {
		t.Fatalf("expected timeout error, got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("waitFor returned late: %v", elapsed)
	}
}

// startScriptedShell starts a loopback TCP server emulating a minimal telnetd
// shell where `sendcmd 1 DB set/save` return only a prompt (exit code 0, no
// error text, like real `sendcmd`), and `DB p TelnetCfg` returns dbReply.
func startScriptedShell(t *testing.T, dbReply string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(15 * time.Second))
				r := bufio.NewReader(c)
				_, _ = c.Write([]byte("\xff\xfd\x01G7615\r\nLogin: "))
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				_, _ = c.Write([]byte("Password: "))
				if _, err := r.ReadString('\n'); err != nil {
					return
				}
				_, _ = c.Write([]byte("\r\n# "))
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimRight(line, "\r\n")
					if strings.HasPrefix(cmd, "sendcmd 1 DB p TelnetCfg") {
						_, _ = c.Write([]byte(cmd + "\r\n" + dbReply + "\r\n# "))
					} else {
						// `sendcmd` exits 0 with no error text even when cspd drops the set.
						_, _ = c.Write([]byte(cmd + "\r\n# "))
					}
				}
			}(c)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return port
}

func loginTestShell(t *testing.T, port int) *Telnet {
	t.Helper()
	tl, err := New("tempuser", "temppass", "127.0.0.1", port)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = tl.Conn.Close() })
	if err := tl.Login(); err != nil {
		t.Fatalf("Login: %v", err)
	}
	return tl
}

func TestSolidifyDetectsSilentlyRejectedWrite(t *testing.T) {
	// Emulates China Unicom cspd dropping `DB set TelnetCfg`: set/save return rc=0
	// with no output, and Lan_Enable stays "0" on read-back.
	const xmlDump = `<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="Lan_Enable" val="0"/><DM name="InitSecLvl" val="0"/></Row></Tbl>`
	tl := loginTestShell(t, startScriptedShell(t, xmlDump))

	err := tl.Solidify()
	if err == nil {
		t.Fatal("Solidify() = nil, want error when Lan_Enable remains 0 after set/save")
	}
	if !strings.Contains(err.Error(), "Lan_Enable") || !strings.Contains(err.Error(), "silently rejected") {
		t.Fatalf("Solidify() error = %v, want it to explain Lan_Enable silent rejection", err)
	}
}

func TestSolidifyPassesWhenReadbackEnabled(t *testing.T) {
	const xmlDump = `<Tbl name="TelnetCfg" RowCount="1"><Row No="0"><DM name="Lan_Enable" val="1"/><DM name="InitSecLvl" val="3"/></Row></Tbl>`
	tl := loginTestShell(t, startScriptedShell(t, xmlDump))

	if err := tl.Solidify(); err != nil {
		t.Fatalf("Solidify() = %v, want nil when Lan_Enable reads back as 1", err)
	}
}

func TestSolidifyNonXMLReadbackKeepsCompatibility(t *testing.T) {
	// Firmwares with non-XML `DB p` output are left to legacy behaviour.
	tl := loginTestShell(t, startScriptedShell(t, "TelnetCfg: OK"))
	if err := tl.Solidify(); err != nil {
		t.Fatalf("Solidify() = %v, want nil for unrecognized non-XML dump format", err)
	}
}
