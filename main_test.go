package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

func TestRun(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"success", 200, `{"data":{"data":{"key":"fake $ * = value","other":"ignored"}}}`},
		{"denied", 403, "private-diagnostic"},
		{"redirect", 307, "private-diagnostic"},
		{"invalid", 200, "private-diagnostic"},
		{"missing", 200, `{"data":{"data":{"other":"ignored"}}}`},
		{"empty", 200, `{"data":{"data":{"key":""}}}`},
		{"number", 200, `{"data":{"data":{"key":123}}}`},
		{"multiline", 200, `{"data":{"data":{"key":"a\nb"}}}`},
		{"nul", 200, `{"data":{"data":{"key":"a\u0000b"}}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if calls.Add(1) != 1 || r.Method != "GET" || r.RequestURI != "/v1/kv/data/team/service" || r.Header.Get("X-Vault-Token") != "dummy" {
					t.Error("unexpected request")
				}
				if tc.status == 307 {
					w.Header().Set("Location", "/redirected")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			invoked := false
			err := run([]string{"kv/team/service", "key", "APP_KEY", "--", "/bin/echo", "two words"}, []string{"VAULT_ADDR=" + server.URL + "/", "VAULT_TOKEN=dummy", "VAULT_SECRET_ID=discard", "APP_KEY=old", "LANG=C"}, server.Client().Transport, func(path string, args, env []string) error {
				invoked = true
				if path != "/bin/echo" || !slices.Equal(args, []string{"/bin/echo", "two words"}) || !slices.Equal(env, []string{"LANG=C", "APP_KEY=fake $ * = value"}) {
					t.Error("unexpected child arguments or environment")
				}
				return nil
			})
			if calls.Load() != 1 || invoked != (tc.name == "success") || (invoked && err != nil) || (!invoked && err != unavailable) {
				t.Fatal("unexpected execution or error")
			}
		})
	}
}

type rejectNetwork struct{ t *testing.T }

func (r rejectNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	r.t.Error("unexpected network access")
	return nil, errors.New("blocked")
}

func TestRejectBeforeRequest(t *testing.T) {
	valid := strings.Fields("kv/a key APP -- /bin/echo")
	for _, bad := range []string{"kv/../a key APP -- /bin/echo", "kv//a key APP -- /bin/echo", "kv/a?x key APP -- /bin/echo", "kv/a key VAULT_TOKEN -- /bin/echo", "kv/a key A=B -- /bin/echo", "kv/a key APP /bin/echo"} {
		if run(strings.Fields(bad), []string{"VAULT_ADDR=https://example.invalid", "VAULT_TOKEN=dummy"}, rejectNetwork{t}, nil) != invalid {
			t.Error("invalid syntax accepted")
		}
	}
	for _, addr := range []string{"", "http://example.invalid", "https://user:dummy@example.invalid", "https://example.invalid/path"} {
		if run(valid, []string{"VAULT_ADDR=" + addr, "VAULT_TOKEN=dummy"}, rejectNetwork{t}, nil) == nil {
			t.Error("invalid endpoint accepted")
		}
	}
	if run(valid, []string{"VAULT_ADDR=https://example.invalid"}, rejectNetwork{t}, nil) == nil {
		t.Error("missing token accepted")
	}
}

// Exercise real process replacement without replacing the test runner.
func TestProcess(t *testing.T) {
	if os.Getenv("ISSUER_TEST_CHILD") == "1" {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"data":{"data":{"key":"dummy-value"}}}`))
		}))
		defer server.Close()
		err := run([]string{"kv/test", "key", "APP_KEY", "--", "/bin/sh", "-c",
			`[ "$APP_KEY" = dummy-value ] && [ -z "${VAULT_TOKEN+x}" ] && exit 37; exit 2`},
			[]string{"VAULT_ADDR=" + server.URL, "VAULT_TOKEN=dummy"}, server.Client().Transport, syscall.Exec)
		t.Fatalf("exec returned: %v", err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProcess$")
	cmd.Env = []string{"ISSUER_TEST_CHILD=1"}
	out, err := cmd.CombinedOutput()
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 37 || len(out) != 0 {
		t.Fatal("unexpected output or exit status")
	}
}
