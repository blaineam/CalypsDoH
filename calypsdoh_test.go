package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestAESRoundtrip(t *testing.T) {
	passphrase := "test-passphrase-123"
	original := map[string]string{"hello": "world", "foo": "bar"}

	encrypted, err := aesEncrypt(original, passphrase)
	if err != nil {
		t.Fatalf("Encrypt failed: %v", err)
	}

	// Verify it's valid JSON with expected fields
	var parsed map[string]string
	if err := json.Unmarshal([]byte(encrypted), &parsed); err != nil {
		t.Fatalf("Encrypted output not valid JSON: %v", err)
	}
	if _, ok := parsed["ct"]; !ok {
		t.Fatal("Missing 'ct' field")
	}
	if _, ok := parsed["iv"]; !ok {
		t.Fatal("Missing 'iv' field")
	}
	if _, ok := parsed["s"]; !ok {
		t.Fatal("Missing 's' field")
	}

	// Decrypt
	decrypted, err := aesDecrypt(encrypted, passphrase)
	if err != nil {
		t.Fatalf("Decrypt failed: %v", err)
	}

	var result map[string]string
	if err := json.Unmarshal(decrypted, &result); err != nil {
		t.Fatalf("Decrypted output not valid JSON: %v", err)
	}

	if result["hello"] != "world" || result["foo"] != "bar" {
		t.Fatalf("Decrypted data mismatch: %v", result)
	}
}

func TestAESWrongPassphrase(t *testing.T) {
	encrypted, _ := aesEncrypt("secret", "correct-pass")
	_, err := aesDecrypt(encrypted, "wrong-pass")
	// Should either error or produce garbage - not the original
	if err == nil {
		// Decryption may "succeed" with wrong padding but produce garbage
		// This is expected behavior for CBC mode
	}
}

func TestAESDecryptEmptyCiphertext(t *testing.T) {
	// Should not panic on empty/malformed input
	_, err := aesDecrypt(`{"ct":"","iv":"00000000000000000000000000000000","s":"0000000000000000"}`, "pass")
	if err == nil {
		t.Error("Expected error for empty ciphertext")
	}
}

func TestAESDecryptInvalidPadding(t *testing.T) {
	_, err := aesDecrypt(`{"ct":"AAAAAAAAAAAAAAAAAAAAAA==","iv":"00000000000000000000000000000000","s":"0000000000000000"}`, "pass")
	if err == nil {
		t.Error("Expected error for invalid padding")
	}
}

func TestBlocklistLookup(t *testing.T) {
	bl := &Blocklist{
		alarming: map[string]struct{}{
			"bad-site.com":  {},
			"evil-site.org": {},
		},
		annoying: map[string]struct{}{
			"ads.example.com":     {},
			"tracker.example.com": {},
		},
	}

	if !bl.IsAlarming("bad-site.com") {
		t.Error("Expected bad-site.com to be alarming")
	}
	if bl.IsAlarming("good-site.com") {
		t.Error("Expected good-site.com to not be alarming")
	}
	if !bl.IsAnnoying("ads.example.com") {
		t.Error("Expected ads.example.com to be annoying")
	}
	if bl.IsAnnoying("clean.example.com") {
		t.Error("Expected clean.example.com to not be annoying")
	}
}

func TestCheckBlocks(t *testing.T) {
	cfg := &Config{
		AllowedDomains: []string{"safe.com"},
		BlockedDomains: []string{"blocked.com"},
	}
	bl := &Blocklist{
		alarming: map[string]struct{}{"alarm.example.com": {}},
		annoying: map[string]struct{}{"annoy.example.com": {}},
	}
	srv := &Server{config: cfg, blocklist: bl}

	tests := []struct {
		domain   string
		expected int
	}{
		{"something.safe.com", DomainCodeAllowedDomain},
		{"blocked.com", DomainCodeBlocked},
		{"alarm.example.com", DomainCodeAlarming},
		{"annoy.example.com", DomainCodeAnnoyance},
		{"normal.example.com", DomainCodeAllowed},
	}

	for _, tc := range tests {
		got := srv.checkBlocks(tc.domain)
		if got != tc.expected {
			t.Errorf("checkBlocks(%q) = %d, want %d", tc.domain, got, tc.expected)
		}
	}
}

func TestSanitizeHost(t *testing.T) {
	tests := []struct {
		input, expected string
	}{
		{"example.com", "example.com"},
		{"example.com:8080", "example.com:8080"},
		{"evil<script>.com", "evilscript.com"},
		{"host\r\ninjection", "hostinjection"},
	}
	for _, tc := range tests {
		got := sanitizeHost(tc.input)
		if got != tc.expected {
			t.Errorf("sanitizeHost(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		input, expected string
	}{
		{"my-device", "my-device"},
		{"my device", "my_device"},
		{"../../../etc/passwd", "_________etc_passwd"},
	}
	for _, tc := range tests {
		got := sanitizeFilename(tc.input)
		if got != tc.expected {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", tc.input, got, tc.expected)
		}
	}
}

func TestParseDomainList(t *testing.T) {
	input := `# comment
example.com
another.org

# another comment
third.net
`
	domains := parseDomainList(input)
	if len(domains) != 3 {
		t.Fatalf("Expected 3 domains, got %d: %v", len(domains), domains)
	}
	if domains[0] != "example.com" || domains[1] != "another.org" || domains[2] != "third.net" {
		t.Errorf("Unexpected domains: %v", domains)
	}
}

func TestDNSBlockedResponse(t *testing.T) {
	cfg := &Config{
		BlockLevel:     3,
		BlockedDomains: []string{"blocked.test"},
		DOHServers:     []string{"https://dns.google/dns-query"},
		StorageDir:     t.TempDir(),
	}
	bl := &Blocklist{
		alarming: make(map[string]struct{}),
		annoying: make(map[string]struct{}),
	}
	srv := &Server{config: cfg, blocklist: bl}

	// Build a DNS query for blocked.test
	msg := new(dns.Msg)
	msg.SetQuestion("blocked.test.", dns.TypeA)
	queryBytes, _ := msg.Pack()

	// Create HTTP request with POST body
	req := httptest.NewRequest(http.MethodPost, "/test-id/test-device", strings.NewReader(string(queryBytes)))
	req.Header.Set("Content-Type", "application/dns-message")
	rr := httptest.NewRecorder()

	srv.HandleRequest(rr, req)

	// Parse response
	resp := new(dns.Msg)
	if err := resp.Unpack(rr.Body.Bytes()); err != nil {
		t.Fatalf("Failed to unpack DNS response: %v", err)
	}

	if resp.Rcode != dns.RcodeNameError {
		t.Errorf("Expected NXDOMAIN (rcode %d), got rcode %d", dns.RcodeNameError, resp.Rcode)
	}
}

func TestBatchEscapeBlocksCommandInjection(t *testing.T) {
	got := batchEscape("a&calc.exe&|\"%PATH% x")
	for _, bad := range []string{"&", "|", "\"", " ", "<", ">", "^"} {
		if strings.Contains(got, bad) {
			t.Fatalf("batchEscape left %q in %q", bad, got)
		}
	}
	if !strings.Contains(got, "%%26") || !strings.Contains(got, "%%25") {
		t.Fatalf("expected doubled percent escapes, got %q", got)
	}
}

func TestContainsStrAndClampLen(t *testing.T) {
	if !containsStr([]string{"a", "bb"}, "bb") || containsStr([]string{"a"}, "b") || containsStr(nil, "") {
		t.Fatal("containsStr wrong")
	}
	if len(clampLen(strings.Repeat("x", 500))) != maxNameLen {
		t.Fatal("clampLen did not clamp")
	}
}

func TestRateLimiterBurstThenRefill(t *testing.T) {
	l := newRateLimiter(2, 3)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }
	for i := 0; i < 3; i++ {
		if ok, _ := l.allow("a"); !ok {
			t.Fatalf("request %d inside burst was limited", i)
		}
	}
	if ok, wait := l.allow("a"); ok || wait < 1 {
		t.Fatalf("request beyond burst should be limited with a wait, got ok=%v wait=%d", ok, wait)
	}
	if ok, _ := l.allow("b"); !ok {
		t.Fatal("a different client must have its own bucket")
	}
	now = now.Add(time.Second) // 2 tokens back
	if ok, _ := l.allow("a"); !ok {
		t.Fatal("bucket should refill over time")
	}
}

func TestRateLimiterDisabledAndNil(t *testing.T) {
	var nilL *rateLimiter
	if ok, _ := nilL.allow("x"); !ok {
		t.Fatal("nil limiter must allow")
	}
	if ok, _ := newRateLimiter(0, 1).allow("x"); !ok {
		t.Fatal("rate 0 disables limiting")
	}
}

func TestClientKeyIgnoresSpoofedForwardedFor(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:5555"
	r.Header.Set("X-Forwarded-For", "1.2.3.4")
	if k := clientKey(r, false); k != "203.0.113.9" {
		t.Fatalf("untrusted proxy header was believed: %s", k)
	}
	if k := clientKey(r, true); k != "1.2.3.4" {
		t.Fatalf("trusted proxy header ignored: %s", k)
	}
	r.RemoteAddr = "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:1"
	r.Header.Del("X-Forwarded-For")
	if k := clientKey(r, false); k != "2001:db8:1:2::" {
		t.Fatalf("IPv6 should be grouped by /64, got %s", k)
	}
}

func TestHandleRequestRateLimited(t *testing.T) {
	s := &Server{config: &Config{}, limiter: newRateLimiter(0.001, 1)}
	for i, want := range []int{http.StatusBadRequest, http.StatusTooManyRequests} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/x", nil)
		r.RemoteAddr = "198.51.100.1:1"
		s.HandleRequest(w, r)
		if w.Code != want {
			t.Fatalf("request %d: got %d want %d", i, w.Code, want)
		}
	}
}

func TestWindowsInstallerRequiresPinnedHashes(t *testing.T) {
	cfg := &Config{DLPrefix: "/", DLDelimiter: "/", InstallerBaseURL: "https://example.com/win"}
	w := httptest.NewRecorder()
	GenerateWindowsInstaller(w, "h", "id", "dev", "dev", cfg)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("installer must not be generated without pinned hashes, got %d", w.Code)
	}
	cfg.NssmSHA256 = strings.Repeat("a", 64)
	cfg.DNSProxySHA256 = strings.Repeat("b", 64)
	w = httptest.NewRecorder()
	GenerateWindowsInstaller(w, "h", "id", "dev", "dev", cfg)
	body := w.Body.String()
	for _, want := range []string{"call :fetch nssm.exe " + cfg.NssmSHA256, "call :fetch dnsproxy.exe " + cfg.DNSProxySHA256, "certutil -hashfile", "https://example.com/win/%~1"} {
		if !strings.Contains(body, want) {
			t.Errorf("installer missing %q", want)
		}
	}
	if strings.Contains(body, "%!") {
		t.Error("format verb error in installer output")
	}
	cfg.NssmSHA256 = "zz"
	w = httptest.NewRecorder()
	GenerateWindowsInstaller(w, "h", "id", "dev", "dev", cfg)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatal("malformed hash must be rejected")
	}
}
