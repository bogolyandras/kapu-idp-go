package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"kapu-idp-go/internal/admin"
	"kapu-idp-go/internal/cli"
	"kapu-idp-go/internal/config"
	"kapu-idp-go/internal/service"
	"kapu-idp-go/internal/store"
	"kapu-idp-go/internal/web"
)

func main() {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DBPath)
	if err != nil {
		log.Fatalf("store: %v", err)
	}
	svc := service.New(st, cfg.Issuer)
	if err := svc.SetDefaultSigningAlg(cfg.SigningAlg); err != nil {
		st.Close()
		log.Fatalf("config: %v", err)
	}
	if err := svc.EnsureBuiltinResources(ctx); err != nil {
		st.Close()
		log.Fatalf("resources: %v", err)
	}

	if len(os.Args) > 1 {
		if !cli.IsCommand(os.Args[1]) {
			fmt.Fprint(os.Stderr, cli.Usage)
			st.Close()
			os.Exit(2)
		}
		c := &cli.CLI{Svc: svc, Out: os.Stdout, Err: os.Stderr, ReadPassword: readPassword}
		code := c.Run(ctx, os.Args[1:])
		st.Close()
		os.Exit(code)
	}
	defer st.Close()

	// Generate the signing keys now, not inside the first login request.
	if err := svc.EnsureKeys(ctx); err != nil {
		log.Fatalf("signing keys: %v", err)
	}

	handler := web.NewHandler(st, svc, strings.HasPrefix(cfg.Issuer, "https://"), web.WithTrustedProxies(cfg.TrustedProxies))
	adminHandler := admin.NewHandler(svc)
	var servers []*http.Server
	if cfg.AdminAddr == "" {
		mux := http.NewServeMux()
		mux.Handle(admin.Prefix+"/", adminHandler)
		mux.Handle("/", handler)
		handler = mux
	} else {
		mux := http.NewServeMux()
		mux.Handle(admin.Prefix+"/", adminHandler)
		servers = append(servers, newServer(cfg.AdminAddr, mux))
	}
	servers = append(servers, newServer(cfg.Addr, handler))

	go maintain(ctx, svc)
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		for _, srv := range servers {
			srv.Shutdown(shutdownCtx)
		}
	}()

	if cfg.IssuerDefaulted {
		log.Printf("warning: KAPU_ISSUER is not set, using %s; set it to the public URL in production", cfg.Issuer)
	}
	log.Printf("issuer %s, listening on %s, database %s", cfg.Issuer, cfg.Addr, cfg.DBPath)
	if cfg.AdminAddr != "" {
		log.Printf("admin API listening on %s", cfg.AdminAddr)
	}
	errc := make(chan error, len(servers))
	for _, srv := range servers {
		go func() { errc <- srv.ListenAndServe() }()
	}
	for range servers {
		if err := <-errc; err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}
}

// maintain periodically deletes expired rows and retired signing keys.
func maintain(ctx context.Context, svc *service.Service) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		n, err := svc.Maintain(ctx)
		if err != nil && ctx.Err() == nil {
			log.Printf("maintenance: %v", err)
		} else if n > 0 {
			log.Printf("maintenance: removed %d expired rows or keys", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func newServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
}

// readPassword prompts on a terminal (twice, without echo). When stdin is not
// a terminal, e.g. `docker exec -i`, it reads a single line from stdin.
func readPassword(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return "", errors.New("no password on stdin")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	fmt.Fprint(os.Stderr, prompt)
	pw, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	fmt.Fprint(os.Stderr, "Confirm password: ")
	again, err := term.ReadPassword(fd)
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return "", err
	}
	if string(pw) != string(again) {
		return "", errors.New("passwords do not match")
	}
	return string(pw), nil
}
