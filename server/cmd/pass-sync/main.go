package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"text/tabwriter"
	"time"

	"pass-sync/internal/api"
	"pass-sync/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "serve":
		err = runServe(args)
	case "device":
		err = runDevice(args)
	case "vault":
		err = runVault(args)
	case "backup":
		err = runBackup(args)
	case "healthcheck":
		err = runHealthcheck(args)
	default:
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `Usage:
  pass-sync serve [--listen 0.0.0.0:8088] [--db /data/pass-sync.db] [--trust-proxy=true]
  pass-sync device add <name> [--db /data/pass-sync.db]
  pass-sync device list [--db /data/pass-sync.db]
  pass-sync device revoke <id-or-name> [--db /data/pass-sync.db]
  pass-sync vault versions [--db /data/pass-sync.db]
  pass-sync vault rollback <version> [--db /data/pass-sync.db]
  pass-sync backup <dest-path> [--db /data/pass-sync.db]
  pass-sync healthcheck [--url http://127.0.0.1:8088/healthz]`)
}

func defaultDBPath() string {
	if v := os.Getenv("PASS_SYNC_DB"); v != "" {
		return v
	}
	return "/data/pass-sync.db"
}

func defaultListenAddr() string {
	if v := os.Getenv("PASS_SYNC_LISTEN"); v != "" {
		return v
	}
	return "0.0.0.0:8088"
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", defaultListenAddr(), "listen address")
	dbPath := fs.String("db", defaultDBPath(), "SQLite database path")
	trustProxy := fs.Bool("trust-proxy", true, "trust X-Forwarded-For from private/loopback reverse proxy")
	if err := fs.Parse(args); err != nil {
		return err
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	handler := api.NewServer(st, api.Config{
		Logger:     logger,
		TrustProxy: *trustProxy,
	})

	srv := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("server_starting", "listen", *listen, "db", *dbPath)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("server_stopping")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

func runDevice(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("expected subcommand: add | list | revoke")
	}
	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("device "+sub, flag.ContinueOnError)
	dbPath := fs.String("db", defaultDBPath(), "SQLite database path")
	if err := fs.Parse(reorderFlags(rest)); err != nil {
		return err
	}
	pos := fs.Args()

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	switch sub {
	case "add":
		if len(pos) != 1 {
			return fmt.Errorf("usage: pass-sync device add <name>")
		}
		dev, token, err := st.AddDevice(ctx, pos[0])
		if err != nil {
			return err
		}
		fmt.Printf("Device added:\n  ID:    %s\n  Name:  %s\n  Token: %s\n\nSave this token now — it cannot be shown again.\n",
			dev.ID, dev.Name, token)
		return nil

	case "list":
		devices, err := st.ListDevices(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tNAME\tSTATUS\tCREATED\tLAST_SEEN")
		for _, d := range devices {
			status := "active"
			if d.RevokedAt != nil {
				status = "revoked"
			}
			lastSeen := "-"
			if d.LastSeenAt != nil {
				lastSeen = time.Unix(*d.LastSeenAt, 0).UTC().Format(time.RFC3339)
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
				d.ID, d.Name, status,
				time.Unix(d.CreatedAt, 0).UTC().Format(time.RFC3339),
				lastSeen,
			)
		}
		return tw.Flush()

	case "revoke":
		if len(pos) != 1 {
			return fmt.Errorf("usage: pass-sync device revoke <id-or-name>")
		}
		n, err := st.RevokeDevice(ctx, pos[0])
		if err != nil {
			return err
		}
		fmt.Printf("Revoked %d device(s).\n", n)
		return nil

	default:
		return fmt.Errorf("unknown device subcommand %q (expected add | list | revoke)", sub)
	}
}

func runVault(args []string) error {
	if len(args) < 1 {
		return fmt.Errorf("expected subcommand: versions | rollback")
	}
	sub := args[0]
	rest := args[1:]

	fs := flag.NewFlagSet("vault "+sub, flag.ContinueOnError)
	dbPath := fs.String("db", defaultDBPath(), "SQLite database path")
	if err := fs.Parse(reorderFlags(rest)); err != nil {
		return err
	}
	pos := fs.Args()

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	ctx := context.Background()
	switch sub {
	case "versions":
		versions, cur, err := st.ListVaultVersions(ctx)
		if err != nil {
			return err
		}
		if len(versions) == 0 {
			fmt.Println("No vault uploaded yet.")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "CUR\tVERSION\tETAG\tEPOCH\tSIZE\tCREATED\tDEVICE")
		for _, v := range versions {
			marker := ""
			if v.Version == cur {
				marker = "*"
			}
			fmt.Fprintf(tw, "%s\t%d\t%s\t%d\t%d\t%s\t%s\n",
				marker, v.Version, v.ETag, v.KeyEpoch, v.Size,
				time.Unix(v.CreatedAt, 0).UTC().Format(time.RFC3339),
				v.DeviceID,
			)
		}
		return tw.Flush()

	case "rollback":
		if len(pos) != 1 {
			return fmt.Errorf("usage: pass-sync vault rollback <version>")
		}
		ver, err := strconv.ParseInt(pos[0], 10, 64)
		if err != nil || ver <= 0 {
			return fmt.Errorf("invalid version number %q", pos[0])
		}
		rec, err := st.RollbackToVersion(ctx, ver)
		if err != nil {
			return err
		}
		fmt.Printf("Rolled back to version %d -> new current version %d (ETag %s, epoch %d)\n",
			ver, rec.Version, rec.ETag, rec.KeyEpoch)
		return nil

	default:
		return fmt.Errorf("unknown vault subcommand %q (expected versions | rollback)", sub)
	}
}

func runBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dbPath := fs.String("db", defaultDBPath(), "SQLite database path")
	if err := fs.Parse(reorderFlags(args)); err != nil {
		return err
	}
	pos := fs.Args()
	if len(pos) != 1 {
		return fmt.Errorf("usage: pass-sync backup <dest-path>")
	}

	st, err := store.Open(*dbPath)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Backup(context.Background(), pos[0]); err != nil {
		return err
	}
	fmt.Printf("Backup written to %s\n", pos[0])
	return nil
}

func runHealthcheck(args []string) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	url := fs.String("url", "http://127.0.0.1:8088/healthz", "healthcheck URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(*url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}

// reorderFlags allows placing `--db ...` after positional args (e.g. `device add Mac --db ...`).
func reorderFlags(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			if i+1 < len(args) && !containsEq(a) && len(args[i+1]) > 0 && args[i+1][0] != '-' {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func containsEq(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '=' {
			return true
		}
	}
	return false
}
