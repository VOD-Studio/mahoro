// Overlay onto transport/sudoku/obfs/httpmask/mahoro_env_proxy_test.go in the
// pinned Mihomo checkout, then run go test -vet=off -overlay <overlay>
// ./transport/sudoku/obfs/httpmask -run '^TestMahoroSplitEnvProxy' -v.
package httpmask

import (
	"net/url"
	"testing"

	"github.com/metacubex/http"
	"golang.org/x/net/http/httpproxy"
)

func TestMahoroSplitEnvProxySelection(t *testing.T) {
	config := httpproxy.Config{
		HTTPProxy:  "proxy.fixture.test:8888",
		HTTPSProxy: "proxy.fixture.test:8888",
		NoProxy: "example.org,.subonly.example.com,*.wildonly.example.com,port.example.com:8080," +
			"192.0.2.0/24,[2001:db8::1]:8080,bücher.example,default.example:80," +
			"::ffff:198.51.100.0/120,2001:db8:24::/48,203.0.113.7:00443",
	}
	choose := config.ProxyFunc()
	cases := []struct {
		target string
		bypass bool
	}{
		{"http://localhost", true},
		{"http://127.2.3.4", true},
		{"http://[::1]", true},
		{"http://[::ffff:127.0.0.1]", true},
		{"http://example.org", true},
		{"http://X.Example.ORG", true},
		{"http://x.subonly.example.com", true},
		{"http://x.wildonly.example.com", true},
		{"http://port.example.com:8080", true},
		{"http://192.0.2.20", true},
		{"http://[2001:db8::1]:8080", true},
		{"http://xn--bcher-kva.example", true},
		{"http://bücher.example", true},
		{"http://default.example", true},
		{"http://198.51.100.120", true},
		{"http://[::ffff:198.51.100.120]", true},
		{"http://[2001:db8:24::7]", true},
		{"http://203.0.113.7:00443", true},
		{"http://LOCALHOST", false},
		{"http://localhost.", false},
		{"http://notexample.org", false},
		{"http://example.org.", false},
		{"http://subonly.example.com", false},
		{"http://wildonly.example.com", false},
		{"http://port.example.com:08080", false},
		{"http://port.example.com", false},
		{"http://192.0.3.20", false},
		{"http://[2001:db8::1]", false},
		{"http://[2001:db8:25::7]", false},
		{"http://203.0.113.7:443", false},
		{"https://default.example", false},
	}
	for _, tc := range cases {
		target, err := url.Parse(tc.target)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.target, err)
		}
		proxy, err := choose(target)
		if err != nil || (proxy == nil) != tc.bypass {
			t.Errorf("select %q returned %v, %v, want bypass=%v", tc.target, proxy, err, tc.bypass)
		}
	}
	config.NoProxy = "irrelevant,*,also-irrelevant"
	config.CGI = true
	const refusal = "refusing to use HTTP_PROXY value in CGI environment; see golang.org/s/cgihttpproxy"
	httpTarget, _ := url.Parse("http://localhost")
	if proxy, err := config.ProxyFunc()(httpTarget); proxy != nil || err == nil || err.Error() != refusal {
		t.Fatalf("CGI HTTP selection returned %v, %v", proxy, err)
	}
	httpsTarget, _ := url.Parse("https://cover.fixture.test")
	if proxy, err := config.ProxyFunc()(httpsTarget); proxy != nil || err != nil {
		t.Fatalf("CGI HTTPS selection returned %v, %v", proxy, err)
	}
}

func TestMahoroSplitEnvProxyURLs(t *testing.T) {
	target, _ := url.Parse("http://cover.fixture.test")
	cases := []struct {
		value, scheme, host, port string
	}{
		{"127.0.0.1:3128", "http", "127.0.0.1", "3128"},
		{"HTTP://User:p%40ss@proxy.test:0080/path?query#fragment", "http", "proxy.test", "0080"},
		{"https://proxy.test", "https", "proxy.test", ""},
		{"socks5://proxy.test", "socks5", "proxy.test", ""},
		{"socks5h://proxy.test", "socks5h", "proxy.test", ""},
		{"ftp://proxy.test:3128", "ftp", "proxy.test", "3128"},
		{"https://[2001:db8::4]:0443", "https", "2001:db8::4", "0443"},
		{"http://[fe80::1%25eth0]:80", "http", "fe80::1%eth0", "80"},
		{"http://%78:80", "http", "http", ""},
		{"http://[bad:80", "http", "http", ""},
		{"proxy with space", "", "", ""},
		{"http://bücher.example", "http", "bücher.example", ""},
		{"//proxy.test:3128", "http", "", ""},
		{"http://proxy.test:99999", "http", "proxy.test", "99999"},
		{"ftp://proxy.test", "ftp", "proxy.test", ""},
		{"::1", "http", ":", "1"},
		{"http://proxy:test:4567", "http", "proxy:test", "4567"},
	}
	for _, tc := range cases {
		proxy, err := (&httpproxy.Config{HTTPProxy: tc.value}).ProxyFunc()(target)
		if err != nil || proxy == nil || proxy.Scheme != tc.scheme || proxy.Hostname() != tc.host || proxy.Port() != tc.port {
			t.Errorf("proxy URL %q returned %v, %v", tc.value, proxy, err)
		}
	}
	for _, value := range []string{"", "%zz", "\t"} {
		if proxy, err := (&httpproxy.Config{HTTPProxy: value}).ProxyFunc()(target); proxy != nil || err != nil {
			t.Errorf("invalid proxy %q returned %v, %v", value, proxy, err)
		}
	}
	proxy, err := (&httpproxy.Config{HTTPProxy: "https://User%3AName:p%40ss%ff@proxy.test"}).ProxyFunc()(target)
	if err != nil || proxy == nil || proxy.User == nil {
		t.Fatalf("escaped proxy credentials omitted: %v", err)
	}
	password, ok := proxy.User.Password()
	if !ok || proxy.User.Username() != "User:Name" || password != "p@ss\xff" {
		t.Fatal("escaped proxy credentials changed")
	}
}

func TestMahoroSplitEnvProxyCache(t *testing.T) {
	for _, key := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "ALL_PROXY", "REQUEST_METHOD"} {
		t.Setenv(key, "")
	}
	t.Setenv("http_proxy", "fallback.fixture.test:8080")
	t.Setenv("HTTPS_PROXY", "socks5h://secure.fixture.test:1080")
	t.Setenv("https_proxy", "ignored.fixture.test")
	t.Setenv("no_proxy", "skip.fixture.test")
	t.Setenv("ALL_PROXY", "ignored.fixture.test:80")
	check := func(address, want string) {
		t.Helper()
		req, err := http.NewRequest("GET", address, nil)
		if err != nil {
			t.Fatal(err)
		}
		proxy, err := http.ProxyFromEnvironment(req)
		got := ""
		if proxy != nil {
			got = proxy.String()
		}
		if err != nil || got != want {
			t.Fatalf("%s selected %q, %v, want %q", address, got, err, want)
		}
	}
	check("http://cover.fixture.test", "http://fallback.fixture.test:8080")
	check("https://cover.fixture.test", "socks5h://secure.fixture.test:1080")
	check("http://skip.fixture.test", "")
	t.Setenv("HTTP_PROXY", "http://changed.fixture.test:8081")
	t.Setenv("NO_PROXY", "*")
	check("http://cover.fixture.test", "http://fallback.fixture.test:8080")
}
