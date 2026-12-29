// protonproxy: a tiny HTTP/HTTPS proxy whose traffic exits through a
// WireGuard tunnel, e.g. a Proton VPN free server. No system VPN adapter needed.
//
// Put protonproxy.exe and a WireGuard .conf file in the same folder and run it.
// On first run it creates settings.txt next to the exe.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

type settings struct {
	listen    string
	username  string
	password  string
	wireguard string
	keepalive int
	domains   []string
}

var proxied atomic.Int64 // successful connections

var progressMu sync.Mutex

type wgConf struct {
	privateKey string // hex
	publicKey  string // hex
	endpoint   string
	addresses  []netip.Addr
	dns        []netip.Addr
	allowedIPs []string
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == firewallFlag {
		addFirewallRule(os.Args[2])
		return
	}
	log.SetFlags(log.Ldate | log.Ltime | log.Lmicroseconds)
	dir := exeDir()
	s, created := loadSettings(filepath.Join(dir, "settings.txt"))
	if created {
		fmt.Println("First run: created settings.txt in", dir)
	}
	if s.password == "" {
		fmt.Println("Proxy login: off")
	} else {
		fmt.Println("Proxy username:", s.username)
		fmt.Println("Proxy password:", s.password)
	}
	fmt.Println()

	_, port, splitErr := net.SplitHostPort(s.listen)
	if splitErr != nil {
		fatal("Invalid listen address " + s.listen + ": " + splitErr.Error())
	}

	confPath, wc, err := findConf(dir, s.wireguard)
	if err != nil {
		fatal("No usable WireGuard config:\n  " + err.Error() +
			"\nPut your Proton .conf file (e.g. proton.conf) next to the exe and run again.")
	}
	confName := filepath.Base(confPath)
	fmt.Println("Using config:", confName)

	// Before anything opens a socket, so Windows does not show its own pop-up.
	ensureFirewallRule(port)

	tnet, err := startTunnel(wc, s.keepalive)
	if err != nil {
		fatal("Could not start the WireGuard tunnel:\n  " + err.Error() +
			"\nCheck " + confName + " (proton.conf) and your internet connection.")
	}
	if err := selfTest(tnet); err != nil {
		fatal("The tunnel could not connect:\n  " + err.Error() +
			"\nCheck " + confName + " (proton.conf): it may be expired or revoked." +
			"\nAlso check your internet connection.")
	}

	ln, err := net.Listen("tcp4", s.listen) // IPv4 only, so the PAC script gets an IPv4 address
	if err != nil {
		fatal("Could not listen on " + s.listen + ":\n  " + err.Error() +
			"\nIs another copy (or Tor / wireproxy) already using that port?")
	}
	urlPort := ":" + port
	if port == "80" {
		urlPort = ""
	}
	fmt.Println()
	fmt.Println("Phone proxy setup (Automatic / PAC URL):")
	if h, err := os.Hostname(); err == nil {
		fmt.Printf("  http://%s.local%s\n", strings.ToLower(h), urlPort)
	}
	for _, ip := range lanAddrs() {
		fmt.Printf("  http://%s%s  (if the name does not work)\n", ip, urlPort)
	}
	fmt.Println()
	if len(s.domains) == 0 {
		fmt.Println("PAC routing: no domains configured; all traffic is DIRECT")
	} else {
		fmt.Println("PAC-routed domains:", strings.Join(s.domains, ", "))
	}
	if s.password == "" {
		fmt.Println("WARNING: no password set, anyone on your network can use this proxy.")
	}
	fmt.Println("Close this window or press Ctrl+C to stop.")
	fmt.Print("[HTTP proxy] successful connections: 0")

	// Shared so that plain HTTP requests can reuse connections through the tunnel.
	transport := &http.Transport{
		DialContext:           tnet.DialContext,
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		DisableCompression:    true,
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go handle(c, transport, tnet, s)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig
	progressMu.Lock()
	fmt.Printf("\r[HTTP proxy] successful connections: %d\n", proxied.Load())
	progressMu.Unlock()
	fmt.Println("Stopping.")
	ln.Close()
}

// ---- settings ----

func loadSettings(path string) (*settings, bool) {
	s := &settings{
		listen:    "0.0.0.0:80",
		username:  "proxy",
		wireguard: "",
		keepalive: 0,
	}
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		s.username = randomDigits(4)
		s.password = randomDigits(4)
		s.domains = []string{"browserleaks.com"}
		text := fmt.Sprintf("# protonproxy settings. Edit, then restart.\n"+
			"# Leave password empty to turn the login off (not recommended).\n"+
			"listen=%s\nusername=%s\npassword=%s\n"+
			"# Config file name. Empty = use any .conf next to the exe.\nwireguard=%s\n"+
			"# Seconds between keepalive packets. 0 = off.\nkeepalive=%d\n"+
			"# Comma-separated domains routed through WireGuard. Subdomains are included.\n"+
			"domains=browserleaks.com\n",
			s.listen, s.username, s.password, s.wireguard, s.keepalive)
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			fatal("Could not create " + path + ":\n  " + err.Error())
		}
		return s, true
	}
	if err != nil {
		fatal("Could not read " + path + ":\n  " + err.Error())
	}
	hasDomainsSetting := false
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch k {
		case "listen":
			s.listen = v
		case "username":
			s.username = v
		case "password":
			s.password = v
		case "wireguard":
			s.wireguard = v
		case "keepalive":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				s.keepalive = n
			}
		case "domains":
			hasDomainsSetting = true
			for _, d := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\t' }) {
				d = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(d)), ".")
				if d != "" {
					s.domains = append(s.domains, d)
				}
			}
		}
	}
	if !hasDomainsSetting {
		addition := "\n# Comma-separated domains routed through WireGuard. Subdomains are included.\ndomains=\n"
		if err := os.WriteFile(path, append(data, []byte(addition)...), 0600); err != nil {
			log.Printf("[WARN] could not add domains setting to %s: %v", path, err)
		} else {
			log.Printf("[CONFIG] added domains= setting to %s", path)
		}
	}
	return s, false
}

func randomDigits(n int) string {
	b := make([]byte, n)
	for i := range b {
		d, err := rand.Int(rand.Reader, big.NewInt(10))
		if err != nil {
			fatal("Could not generate a login: " + err.Error())
		}
		b[i] = '0' + byte(d.Int64())
	}
	return string(b)
}

// ---- WireGuard config ----

// findConf uses the file named in settings.txt if it exists, otherwise the
// first valid .conf file (alphabetically) in dir.
func findConf(dir, name string) (string, *wgConf, error) {
	if name != "" {
		path := name
		if !filepath.IsAbs(path) {
			path = filepath.Join(dir, path)
		}
		if _, err := os.Stat(path); err == nil {
			wc, err := parseWG(path)
			if err != nil {
				return "", nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
			}
			return path, wc, nil
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", nil, err
	}
	problem := errors.New("no .conf file found")
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".conf") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		wc, err := parseWG(path)
		if err == nil {
			return path, wc, nil
		}
		problem = fmt.Errorf("%s: %w", e.Name(), err)
	}
	return "", nil, problem
}

func parseWG(path string) (*wgConf, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &wgConf{}
	section := ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if i := strings.Index(line, "#"); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		switch section + "." + k {
		case "interface.privatekey":
			if c.privateKey, err = keyToHex(v); err != nil {
				return nil, fmt.Errorf("bad PrivateKey: %w", err)
			}
		case "interface.address":
			for _, p := range strings.Split(v, ",") {
				if pf, e := netip.ParsePrefix(strings.TrimSpace(p)); e == nil {
					c.addresses = append(c.addresses, pf.Addr())
				}
			}
		case "interface.dns":
			for _, p := range strings.Split(v, ",") {
				if a, e := netip.ParseAddr(strings.TrimSpace(p)); e == nil {
					c.dns = append(c.dns, a)
				}
			}
		case "peer.publickey":
			if c.publicKey, err = keyToHex(v); err != nil {
				return nil, fmt.Errorf("bad PublicKey: %w", err)
			}
		case "peer.allowedips":
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					c.allowedIPs = append(c.allowedIPs, p)
				}
			}
		case "peer.endpoint":
			c.endpoint = v
		}
	}
	switch {
	case c.privateKey == "":
		return nil, fmt.Errorf("no PrivateKey found")
	case c.publicKey == "":
		return nil, fmt.Errorf("no [Peer] PublicKey found")
	case c.endpoint == "":
		return nil, fmt.Errorf("no [Peer] Endpoint found")
	case len(c.addresses) == 0:
		return nil, fmt.Errorf("no Address found")
	}
	if len(c.allowedIPs) == 0 {
		c.allowedIPs = []string{"0.0.0.0/0"}
	}
	if len(c.dns) == 0 {
		c.dns = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
	}
	return c, nil
}

func keyToHex(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return "", err
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("key should be 32 bytes, got %d", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

// ---- tunnel ----

func startTunnel(wc *wgConf, keepalive int) (*netstack.Net, error) {
	tun, tnet, err := netstack.CreateNetTUN(wc.addresses, wc.dns, 1280)
	if err != nil {
		return nil, err
	}
	ep, err := net.ResolveUDPAddr("udp", wc.endpoint)
	if err != nil {
		return nil, fmt.Errorf("bad Endpoint %q: %w", wc.endpoint, err)
	}
	dev := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "wg: "))

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", wc.privateKey)
	fmt.Fprintf(&b, "public_key=%s\n", wc.publicKey)
	fmt.Fprintf(&b, "endpoint=%s\n", ep.String())
	fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", keepalive)
	for _, ip := range wc.allowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", ip)
	}
	if err := dev.IpcSet(b.String()); err != nil {
		return nil, err
	}
	if err := dev.Up(); err != nil {
		return nil, err
	}
	return tnet, nil
}

// selfTest checks that traffic passes through the tunnel, retrying in case the
// network is still coming up (e.g. just after logging in).
func selfTest(tnet *netstack.Net) error {
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{DialContext: tnet.DialContext},
	}
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		fmt.Printf("Testing tunnel (%d/3)...\n", attempt)
		var resp *http.Response
		if resp, err = client.Get("https://ipinfo.io/country"); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				fmt.Println("Tunnel OK. Exit country:", strings.TrimSpace(string(body)))
			} else {
				fmt.Println("Tunnel OK.")
			}
			return nil
		}
		// ipinfo.io itself may be down, so try a plain connection too.
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, dialErr := tnet.DialContext(ctx, "tcp", "1.1.1.1:443")
		cancel()
		if dialErr == nil {
			c.Close()
			fmt.Println("Tunnel OK.")
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return err
}

// ---- proxy and PAC hosting ----

// generatePAC creates a PAC script that sends the listed domains to proxyAddress.
func generatePAC(domains []string, proxyAddress string) string {
	var b strings.Builder
	b.WriteString("var domains = [")
	for i, d := range domains {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%q", d)
	}
	b.WriteString("];\n\n")
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  host = host.toLowerCase();\n")
	b.WriteString("  for (var i = 0; i < domains.length; i++) {\n")
	b.WriteString("    var d = domains[i];\n")
	fmt.Fprintf(&b, "    if (host === d || shExpMatch(host, %q + d))\n", "*.")
	fmt.Fprintf(&b, "      return %q;\n", "PROXY "+proxyAddress+"; DIRECT")
	b.WriteString("  }\n")
	fmt.Fprintf(&b, "  return %q;\n", "DIRECT")
	b.WriteString("}\n")
	return b.String()
}

func handle(c net.Conn, transport *http.Transport, tnet *netstack.Net, s *settings) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		// Ignore non-HTTP traffic and incomplete probes; only report identifiable
		// HTTP proxy failures below.
		return
	}

	// The PAC endpoint is local hosting, not a proxied connection: don't count
	// or log PAC requests in the HTTP-proxy activity display.
	if req.Method == http.MethodGet && !req.URL.IsAbs() && (req.URL.Path == "/proxy.pac" || req.URL.Path == "/") {
		// Use the address the client actually reached, which stays correct with
		// several network adapters or after the PC's IP changes.
		pac := generatePAC(s.domains, c.LocalAddr().String())
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n%s", len(pac), pac)
		return
	}

	auth := checkProxyAuth(req, s)
	if auth != authAccepted {
		io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\n"+
			"Proxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		if auth == authRejected {
			// Only log credentials that were actually supplied and rejected.
			// A missing Proxy-Authorization header is a normal 407 challenge,
			// commonly seen on the first CONNECT for each HTTPS connection.
			logProxyError("[AUTH-FAIL] client=%s target=%s (invalid proxy credentials)", c.RemoteAddr(), req.Host)
		}
		return
	}

	if req.Method != http.MethodConnect {
		if req.URL == nil || !req.URL.IsAbs() || req.URL.Host == "" {
			io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			logProxyError("[ERROR] invalid forward-proxy request client=%s method=%s", c.RemoteAddr(), req.Method)
			return
		}
		forwardHTTP(c, req, transport)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	remote, err := tnet.DialContext(ctx, "tcp", req.Host)
	if err != nil {
		io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		logProxyError("[ERROR] tunnel dial failed client=%s target=%s error=%v", c.RemoteAddr(), req.Host, err)
		return
	}
	defer remote.Close()
	markProxySuccess()
	io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	c.SetDeadline(time.Time{})

	done := make(chan copyResult, 2)
	go func() { _, e := io.Copy(remote, br); done <- copyResult{"up", e} }()
	go func() { _, e := io.Copy(c, remote); done <- copyResult{"down", e} }()
	first := <-done
	// Close both sides so that the other copy stops too.
	_ = remote.Close()
	_ = c.Close()
	second := <-done
	for _, r := range []copyResult{first, second} {
		if r.err != nil && !isClosedConnError(r.err) {
			logProxyError("[ERROR] copy %s target=%s: %v", r.direction, req.Host, r.err)
		}
	}
}

// forwardHTTP handles ordinary HTTP proxy requests (absolute-form URLs). HTTPS
// requests use CONNECT and are handled by the tunnel-copy path below.
func forwardHTTP(clientConn net.Conn, req *http.Request, transport *http.Transport) {
	_ = clientConn.SetDeadline(time.Time{})
	target := req.URL.String()
	req.RequestURI = ""
	req.Close = false // let the upstream connection be reused
	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	resp, err := transport.RoundTrip(req)
	if err != nil {
		io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		logProxyError("[ERROR] HTTP tunnel request failed target=%s error=%v", target, err)
		return
	}
	defer resp.Body.Close()
	resp.Close = true // one request per client connection
	if err := resp.Write(clientConn); err != nil {
		logProxyError("[ERROR] writing HTTP response target=%s: %v", target, err)
	} else {
		markProxySuccess()
	}
}

type copyResult struct {
	direction string
	err       error
}

func markProxySuccess() {
	n := proxied.Add(1)
	// Refresh the single-line counter immediately for every successful proxy
	// connection. The mutex keeps concurrent handlers from interleaving output.
	progressMu.Lock()
	fmt.Printf("\r[HTTP proxy] successful connections: %d", n)
	progressMu.Unlock()
}

func logProxyError(format string, args ...any) {
	progressMu.Lock()
	defer progressMu.Unlock()
	fmt.Print("\r                                                                                \r")
	log.Printf(format, args...)
	fmt.Printf("[HTTP proxy] successful connections: %d", proxied.Load())
}

func isClosedConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return true
	}
	// Clients often disconnect abruptly (a phone sleeping or leaving Wi-Fi),
	// so treat these as normal stream teardown.
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"closed network connection", "broken pipe", "connection reset by peer",
		"forcibly closed by the remote host", "wsarecv", "wsaeconnreset", "connection aborted"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

type proxyAuthResult uint8

const (
	authAccepted proxyAuthResult = iota
	authMissing
	authRejected
)

// checkProxyAuth distinguishes an initial, credential-free proxy request from
// credentials that were actually supplied but are invalid. Authentication
// scheme names are case-insensitive per HTTP semantics.
func checkProxyAuth(r *http.Request, s *settings) proxyAuthResult {
	if s.password == "" {
		return authAccepted
	}

	h := strings.TrimSpace(r.Header.Get("Proxy-Authorization"))
	if h == "" {
		return authMissing
	}

	parts := strings.Fields(h)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Basic") {
		return authRejected
	}
	credentials := parts[1]

	raw, err := base64.StdEncoding.DecodeString(credentials)
	if err != nil {
		return authRejected
	}
	want := s.username + ":" + s.password
	if subtle.ConstantTimeCompare(raw, []byte(want)) != 1 {
		return authRejected
	}
	return authAccepted
}

// ---- helpers ----

func exeDir() string {
	p, err := os.Executable()
	if err != nil {
		return "."
	}
	return filepath.Dir(p)
}

func lanAddrs() []string {
	var out []string
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip4 := ipn.IP.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
				out = append(out, ip4.String())
			}
		}
	}
	return out
}

// fatal prints a message and waits for Enter, so a double-clicked window
// stays open long enough to read it.
func fatal(msg string) {
	fmt.Println()
	fmt.Println(msg)
	fmt.Println()
	fmt.Print("Press Enter to close...")
	bufio.NewReader(os.Stdin).ReadString('\n')
	os.Exit(1)
}
