package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var (
	segment     = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]*$`)
	envName     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
	invalid     = errors.New("usage: vault-issuer MOUNT/PATH FIELD ENV_NAME -- PROGRAM [ARG ...]")
	unavailable = errors.New("cannot load requested Vault field")
)

func request(addr, token, path string) (*http.Request, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || token == "" {
		return nil, errors.New("provide an HTTPS VAULT_ADDR and a nonempty VAULT_TOKEN")
	}
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return nil, invalid
	}
	for _, part := range parts {
		if !segment.MatchString(part) {
			return nil, invalid
		}
	}
	u.Path = "/v1/" + parts[0] + "/data/" + strings.Join(parts[1:], "/")
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, unavailable
	}
	req.Header.Set("X-Vault-Token", token)
	return req, nil
}

func readField(transport http.RoundTripper, req *http.Request, field string) (string, error) {
	client := http.Client{Transport: transport, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return "", unavailable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", unavailable
	}
	const limit = 2 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var kv struct {
		Data struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if err != nil || len(body) > limit || json.Unmarshal(body, &kv) != nil {
		return "", unavailable
	}
	var value string
	if json.Unmarshal(kv.Data.Data[field], &value) != nil || value == "" || strings.ContainsAny(value, "\x00\r\n") {
		return "", unavailable
	}
	return value, nil
}

func run(args, env []string, transport http.RoundTripper, replace func(string, []string, []string) error) error {
	if len(args) < 5 || args[3] != "--" || !segment.MatchString(args[1]) || !envName.MatchString(args[2]) || strings.HasPrefix(args[2], "VAULT_") {
		return invalid
	}
	program, err := exec.LookPath(args[4])
	if err != nil {
		return errors.New("program unavailable")
	}
	var addr, token string
	child := make([]string, 0, len(env)+1)
	for _, entry := range env {
		key, val, _ := strings.Cut(entry, "=")
		switch key {
		case "VAULT_ADDR":
			addr = val
		case "VAULT_TOKEN":
			token = val
		}
		if key != args[2] && !strings.HasPrefix(key, "VAULT_") {
			child = append(child, entry)
		}
	}
	req, err := request(addr, token, args[0])
	if err != nil {
		return err
	}
	value, err := readField(transport, req, args[1])
	if err != nil {
		return err
	}
	child = append(child, args[2]+"="+value)
	if replace(program, args[4:], child) != nil {
		return errors.New("cannot execute program")
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Environ(), nil, syscall.Exec); err != nil {
		fmt.Fprintln(os.Stderr, "vault-issuer:", err)
		os.Exit(1)
	}
}
