package main

import (
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"time"
)

func main() {
	serverURL := flag.String("server", "http://k8s-issuer-auth-server:8080", "central auth server URL")
	tokenPath := flag.String("token-path", "/var/run/secrets/tokens/auth-token", "path to projected SA token")
	endpoint := flag.String("endpoint", "/api/v1/whoami", "server endpoint to call")
	interval := flag.Duration("interval", 0, "repeat interval (0 = run once)")
	insecure := flag.Bool("insecure", false, "skip TLS verification for server connection")
	flag.Parse()

	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo})))

	client := &http.Client{Timeout: 10 * time.Second}
	if *insecure {
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}

	for {
		if err := dial(client, *serverURL+*endpoint, *tokenPath); err != nil {
			slog.Error("request failed", "error", err)
		}
		if *interval == 0 {
			break
		}
		time.Sleep(*interval)
	}
}

func dial(client *http.Client, url, tokenPath string) error {
	token, err := os.ReadFile(tokenPath)
	if err != nil {
		return fmt.Errorf("reading token from %s: %w", tokenPath, err)
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return fmt.Errorf("creating request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+string(token))

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("sending request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		slog.Error("server rejected request", "status", resp.StatusCode, "body", string(body))
		return fmt.Errorf("server returned %d", resp.StatusCode)
	}

	slog.Info("authenticated successfully", "response", string(body))
	return nil
}
