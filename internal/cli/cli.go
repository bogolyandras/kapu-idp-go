// Package cli implements the administrative subcommands. They run against the
// SQLite file directly, so they must be executed where the database lives.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"kapu-idp-go/internal/service"
)

// Usage is printed for unknown or incomplete commands.
const Usage = `usage: kapu-idp-go [command]

With no command the server starts. Commands:

  admin-user add --username <name> --email <email>
  client add --id <id> --redirect-uri <uri>... [--name <n>] [--scope "openid profile"] [--public]
  client list
  client delete <id>
  admin-key create --name <name> [--expires 90d]
  admin-key list
  admin-key revoke <name>
`

// IsCommand reports whether arg is the first word of a CLI command.
func IsCommand(arg string) bool {
	switch arg {
	case "admin-user", "client", "admin-key", "help", "-h", "--help":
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
	case "admin-key create":
		err = c.adminKeyCreate(ctx, rest)
	case "admin-key list":
		err = c.adminKeyList(ctx, rest)
	case "admin-key revoke":
		err = c.adminKeyRevoke(ctx, rest)
	default:
		fmt.Fprint(c.Err, Usage)
		return errUsage
	}
	return err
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
	public := fs.Bool("public", false, "public client without a secret (PKCE only)")
	var uris stringList
	fs.Var(&uris, "redirect-uri", "allowed redirect URI, exact match (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" || fs.NArg() != 0 {
		return errors.New("client add requires --id and at least one --redirect-uri")
	}
	cl, secret, err := c.Svc.CreateClient(ctx, service.CreateClientParams{
		ID: *id, Name: *name, RedirectURIs: uris, Scopes: strings.Fields(*scope), Confidential: !*public,
	})
	if err != nil {
		return err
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
	fmt.Fprintln(tw, "ID\tTYPE\tSCOPES\tREDIRECT URIS")
	for _, cl := range clients {
		typ := "confidential"
		if cl.Public() {
			typ = "public"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", cl.ID, typ, strings.Join(cl.Scopes, " "), strings.Join(cl.RedirectURIs, ", "))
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

func (c *CLI) adminKeyCreate(ctx context.Context, args []string) error {
	fs := c.flags("admin-key create")
	name := fs.String("name", "", "key name")
	expires := fs.String("expires", "", `lifetime, e.g. "90d" or "720h" (default: never expires)`)
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || fs.NArg() != 0 {
		return errors.New("admin-key create requires --name")
	}
	var ttl time.Duration
	if *expires != "" {
		var err error
		if ttl, err = parseLifetime(*expires); err != nil {
			return err
		}
	}
	key, k, err := c.Svc.CreateAdminKey(ctx, *name, ttl)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "created admin key %s\n", k.Name)
	if k.ExpiresAt != nil {
		fmt.Fprintf(c.Out, "expires: %s\n", k.ExpiresAt.Format(time.RFC3339))
	}
	fmt.Fprintf(c.Out, "key (shown once, store it now): %s\n", key)
	return nil
}

func (c *CLI) adminKeyList(ctx context.Context, args []string) error {
	if len(args) != 0 {
		return errors.New("admin-key list takes no arguments")
	}
	keys, err := c.Svc.ListAdminKeys(ctx)
	if err != nil {
		return err
	}
	now := time.Now()
	tw := tabwriter.NewWriter(c.Out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tSTATUS\tCREATED\tEXPIRES")
	for _, k := range keys {
		status := "active"
		switch {
		case k.RevokedAt != nil:
			status = "revoked"
		case !k.Active(now):
			status = "expired"
		}
		exp := "never"
		if k.ExpiresAt != nil {
			exp = k.ExpiresAt.Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", k.Name, status, k.CreatedAt.Format(time.RFC3339), exp)
	}
	return tw.Flush()
}

func (c *CLI) adminKeyRevoke(ctx context.Context, args []string) error {
	if len(args) != 1 {
		return errors.New("usage: admin-key revoke <name>")
	}
	if err := c.Svc.RevokeAdminKey(ctx, args[0]); err != nil {
		return err
	}
	fmt.Fprintf(c.Out, "revoked admin key %s\n", args[0])
	return nil
}

// parseLifetime accepts time.ParseDuration syntax plus a "d" (days) suffix.
func parseLifetime(s string) (time.Duration, error) {
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil || n <= 0 || n > 36500 {
			return 0, fmt.Errorf("invalid --expires %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid --expires %q", s)
	}
	return d, nil
}
