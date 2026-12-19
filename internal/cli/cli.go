// Package cli implements the administrative subcommands. They run against the
// SQLite file directly, so they must be executed where the database lives.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"kapu-idp-go/internal/service"
)

// Usage is printed for unknown or incomplete commands.
const Usage = `usage: kapu-idp-go [command]

With no command the server starts. Commands:

  admin-user add --username <name> --email <email>
  client add --id <id> --redirect-uri <uri>... [--name <n>] [--scope "openid profile"] [--grants "authorization_code refresh_token"] [--public] [--signing-alg ES256|RS256]
  client list
  client delete <id>
  key rotate [--alg ES256|RS256]
`

// IsCommand reports whether arg is the first word of a CLI command.
func IsCommand(arg string) bool {
	switch arg {
	case "admin-user", "client", "key", "help", "-h", "--help":
		return true
	}
	return false
}

// CLI runs commands against a service.
type CLI struct {
	Svc *service.Service
	Out io.Writer
	Err io.Writer
	// ReadPassword prompts for a new password (without echo when possible).
	ReadPassword func(prompt string) (string, error)
}

// Run executes args (without the program name) and returns the exit code.
func (c *CLI) Run(ctx context.Context, args []string) int {
	if err := c.run(ctx, args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		fmt.Fprintln(c.Err, "error:", err)
		return 1
	}
	return 0
}

var errUsage = errors.New("invalid usage")

func (c *CLI) run(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprint(c.Out, Usage)
		return nil
	}
	cmd, rest := args[0], args[1:]
	sub := ""
	if len(rest) > 0 {
		sub, rest = rest[0], rest[1:]
	}
	var err error
	switch cmd + " " + sub {
	case "admin-user add":
		err = c.adminUserAdd(ctx, rest)
	case "client add":
		err = c.clientAdd(ctx, rest)
	case "client list":
		err = c.clientList(ctx, rest)
	case "client delete":
		err = c.clientDelete(ctx, rest)
	case "key rotate":
		err = c.keyRotate(ctx, rest)
	default:
		fmt.Fprint(c.Err, Usage)
		return errUsage
	}
	return err
}

func (c *CLI) keyRotate(ctx context.Context, args []string) error {
	fs := c.flags("key rotate")
	alg := fs.String("alg", "", "algorithm to rotate: ES256 or RS256 (default: every algorithm that has an active key)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("usage: key rotate [--alg ES256|RS256]")
	}
	algs := []string{*alg}
	if *alg == "" {
		var err error
		if algs, err = c.Svc.ActiveSigningAlgs(ctx); err != nil {
			return err
		}
		if len(algs) == 0 {
			algs = []string{c.Svc.DefaultSigningAlg()}
		}
	}
	for _, a := range algs {
		kid, err := c.Svc.RotateSigningKey(ctx, a)
		if err != nil {
			return err
		}
		fmt.Fprintf(c.Out, "new %s signing key %s is active; the previous key stays in the JWKS for a while so issued tokens keep working\n", a, kid)
	}
	return nil
}

func (c *CLI) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.Err)
	return fs
}

func (c *CLI) adminUserAdd(ctx context.Context, args []string) error {
	fs := c.flags("admin-user add")
	username := fs.String("username", "", "username")
	email := fs.String("email", "", "email address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *username == "" || *email == "" || fs.NArg() != 0 {
		return errors.New("admin-user add requires --username and --email (the password is prompted)")
	}
	pw, err := c.ReadPassword("Password: ")
	if err != nil {
		return err
	}
	u, err := c.Svc.CreateUser(ctx, service.CreateUserParams{
		Username: *username, Email: *email, Password: pw, IsAdmin: true,
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "created admin user %s (%s)\n", u.Username, u.ID)
	return nil
}

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

func (c *CLI) clientAdd(ctx context.Context, args []string) error {
	fs := c.flags("client add")
	id := fs.String("id", "", "client ID (chosen by you)")
	name := fs.String("name", "", "display name (default: the ID)")
	scope := fs.String("scope", "openid profile email", "space-separated scopes the client may request")
	grants := fs.String("grants", "", "space-separated grant types (default: derived from the scopes)")
	public := fs.Bool("public", false, "public client without a secret (PKCE only)")
	signingAlg := fs.String("signing-alg", "", "algorithm that signs the client's tokens: ES256 or RS256 (default: the server default)")
	var uris stringList
	fs.Var(&uris, "redirect-uri", "allowed redirect URI, exact match (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" || fs.NArg() != 0 {
		return errors.New("client add requires --id (and at least one --redirect-uri unless the only scope is admin:config)")
	}
	cl, secret, err := c.Svc.CreateClient(ctx, service.CreateClientParams{
		ID: *id, Name: *name, RedirectURIs: uris, Scopes: strings.Fields(*scope), GrantTypes: strings.Fields(*grants), Confidential: !*public, SigningAlg: *signingAlg,
	})
	if err != nil {
		return err
	}
	if len(cl.Scopes) != 1 || cl.Scopes[0] != "admin:config" {
		fmt.Fprintln(c.Err, "warning: only the bootstrap client (scope admin:config only) should be created here; manage other clients with the admin API (Terraform), or they will not be in its state")
	}
	fmt.Fprintf(c.Out, "created client %s\n", cl.ID)
	if secret != "" {
		fmt.Fprintf(c.Out, "client secret (shown once, store it now): %s\n", secret)
	}
	return nil
}

func (c *CLI) clientList(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errors.New("client list takes no arguments")
	}
	clients, err := c.Svc.ListClients(ctx)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(c.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTYPE\tSIGNING\tSCOPES\tGRANTS\tREDIRECT URIS")
	for _, cl := range clients {
		typ := "confidential"
		if cl.Public() {
			typ = "public"
		}
		alg := cl.SigningAlg
		if alg == "" {
			alg = c.Svc.DefaultSigningAlg()
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", cl.ID, typ, alg, strings.Join(cl.Scopes, " "), strings.Join(cl.GrantTypes, " "), strings.Join(cl.RedirectURIs, ", "))
	}
	return tw.Flush()
}

func (c *CLI) clientDelete(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: client delete <id>")
	}
	if err := c.Svc.DeleteClient(ctx, args[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "deleted client %s\n", args[0])
	return nil
}
