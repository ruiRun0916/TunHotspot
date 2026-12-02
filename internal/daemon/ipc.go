package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/ruiRun0916/VPNHotspot-/internal/config"
)

func (d *Daemon) startIPC() (*http.Server, error) {
	if err := os.MkdirAll(filepath.Dir(d.opts.SocketPath), 0o755); err != nil {
		return nil, err
	}
	_ = os.Remove(d.opts.SocketPath)

	ln, err := net.Listen("unix", d.opts.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", d.opts.SocketPath, err)
	}
	_ = os.Chmod(d.opts.SocketPath, 0o600)

	mux := http.NewServeMux()
	mux.HandleFunc("/status", d.handleStatus)
	mux.HandleFunc("/config", d.handleConfig)
	mux.HandleFunc("/toggle", d.handleToggle)
	mux.HandleFunc("/enable", d.handleSetEnabled(true))
	mux.HandleFunc("/disable", d.handleSetEnabled(false))
	mux.HandleFunc("/reload", d.handleReload)
	mux.HandleFunc("/clean", d.handleClean)
	mux.HandleFunc("/block", d.handleBlock(true))
	mux.HandleFunc("/unblock", d.handleBlock(false))
	mux.HandleFunc("/logs", d.handleLogs)
	mux.HandleFunc("/stop", d.handleStop)

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			d.logger.Log("error", "IPC server error: %v", err)
		}
	}()
	return srv, nil
}

func (d *Daemon) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("refresh") == "1" {
		_ = d.ReconcileSync(r.Context())
	}
	writeJSON(w, http.StatusOK, d.GetStatus())
}

func (d *Daemon) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, d.GetConfig())
	case http.MethodPost, http.MethodPut:
		var cfg config.Config
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&cfg); err != nil {
			writeErr(w, http.StatusBadRequest, fmt.Errorf("decode config: %w", err))
			return
		}
		if err := d.UpdateConfig(cfg, true); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		writeJSON(w, http.StatusOK, d.GetStatus())
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func (d *Daemon) handleToggle(w http.ResponseWriter, r *http.Request) {
	cfg := d.GetConfig()
	cfg.Enabled = !cfg.Enabled
	if err := d.UpdateConfig(cfg, true); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, d.GetStatus())
}

func (d *Daemon) handleSetEnabled(enabled bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := d.GetConfig()
		cfg.Enabled = enabled
		if err := d.UpdateConfig(cfg, true); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, d.GetStatus())
	}
}

func (d *Daemon) handleReload(w http.ResponseWriter, r *http.Request) {
	if err := d.ReloadConfig(); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, d.GetStatus())
}

func (d *Daemon) handleClean(w http.ResponseWriter, r *http.Request) {
	if err := d.CleanNow(r.Context()); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	if d.GetConfig().Enabled {
		_ = d.ReconcileSync(r.Context())
	}
	writeJSON(w, http.StatusOK, d.GetStatus())
}

func (d *Daemon) handleBlock(block bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			MAC string `json:"mac"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		mac, err := config.NormalizeMAC(req.MAC)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err)
			return
		}
		cfg := d.GetConfig()
		if block {
			if !slices.Contains(cfg.BlockedMACs, mac) {
				cfg.BlockedMACs = append(cfg.BlockedMACs, mac)
			}
		} else {
			cfg.BlockedMACs = slices.DeleteFunc(cfg.BlockedMACs, func(s string) bool { return s == mac })
		}
		if err := d.UpdateConfig(cfg, true); err != nil {
			writeErr(w, http.StatusInternalServerError, err)
			return
		}
		writeJSON(w, http.StatusOK, d.GetStatus())
	}
}

func (d *Daemon) handleLogs(w http.ResponseWriter, r *http.Request) {
	limit := 150
	if raw := r.URL.Query().Get("lines"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lines": d.logger.Recent(limit),
	})
}

func (d *Daemon) handleStop(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"stopping": true})
	go func() {
		time.Sleep(50 * time.Millisecond)
		d.Stop()
	}()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, err error) {
	writeJSON(w, code, map[string]string{"error": err.Error()})
}

// Client talks to a running vpnhotspotd daemon over its root-only Unix socket.
type ClientIPC struct {
	httpClient *http.Client
}

func NewIPCClient(socketPath string) *ClientIPC {
	if socketPath == "" {
		socketPath = config.DefaultSocketPath
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var dialer net.Dialer
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &ClientIPC{
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   10 * time.Second,
		},
	}
}

func (c *ClientIPC) DoJSON(method, path string, body any, out any) error {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://unix"+path, reader)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		var apiErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &apiErr) == nil && apiErr.Error != "" {
			return fmt.Errorf("%s", apiErr.Error)
		}
		return fmt.Errorf("daemon returned HTTP %d: %s", resp.StatusCode, string(data))
	}
	if out != nil {
		return json.Unmarshal(data, out)
	}
	return nil
}
