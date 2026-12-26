package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os/signal"
	"strings"
	"syscall"

	"patchsight/internal/secret"
	"patchsight/internal/zabbixsetup"
)

// runSetupZabbix implements `patchsight setup-zabbix`: it provisions the Zabbix side through the
// API (templates, read-only role, user group, user, token, status host). The admin token and
// the status password come from files only. Exit code 0 means Zabbix is set up (or, with
// -dry-run, that the plan was printed); 1 is a failure; 2 is a usage error.
func runSetupZabbix(args []string, w io.Writer) int {
	fs := flag.NewFlagSet("setup-zabbix", flag.ContinueOnError)
	fs.SetOutput(w)
	o := zabbixsetup.Options{}
	var groups, adminFile, passFile string
	fs.StringVar(&o.URL, "url", "", "Zabbix API URL, for example https://zabbix.example.com/api_jsonrpc.php")
	fs.BoolVar(&o.AllowHTTP, "allow-http", false, "accept an http:// Zabbix URL (lab only: the admin token goes in clear text)")
	fs.StringVar(&adminFile, "admin-token-file", "", "file with a one-time admin API token (Super admin)")
	fs.StringVar(&groups, "host-group", "", "host group names (comma separated): read access, and the inventory template link")
	fs.BoolVar(&o.NoTemplateLink, "no-template-link", false, "do not link the inventory template to the hosts")
	fs.StringVar(&o.PatchSightURL, "patchsight-url", "", "public URL of PatchSight, for example https://patchsight.example.com")
	fs.StringVar(&passFile, "status-password-file", "", "file with the clear-text password of the status user")
	fs.StringVar(&o.TokenOut, "token-out", "", "file for the new read-only token (mode 0640)")
	fs.BoolVar(&o.DryRun, "dry-run", false, "print the planned API calls and change nothing")
	fs.BoolVar(&o.RotateToken, "rotate-token", false, "replace an existing read-only token")
	fs.BoolVar(&o.UpdatePassword, "update-password", false, "write the status password macro again")
	fs.BoolVar(&o.UpdateTemplates, "update-templates", false, "import the templates again when they exist")
	fs.StringVar(&o.InventoryTemplate, "inventory-template", "", "inventory template file (default: lab/zabbix/"+zabbixsetup.InventoryTemplateFile+" of the checkout of the binary, never of the working directory)")
	fs.StringVar(&o.StatusTemplate, "status-template", "", "status template file (default: lab/zabbix/"+zabbixsetup.StatusTemplateFile+" of the checkout of the binary, never of the working directory)")
	fs.StringVar(&o.StatusHost, "status-host", "patchsight-app", "name of the Zabbix host that carries the status template")
	fs.StringVar(&o.StatusUser, "status-user", "pw-status", "value of the macro {$PW.STATUS.USER}")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if adminFile == "" || passFile == "" {
		if _, err := fmt.Fprintln(w, "setup-zabbix: -admin-token-file and -status-password-file are required"); err != nil {
			return 2
		}
		return 2
	}
	for _, g := range strings.Split(groups, ",") {
		if g = strings.TrimSpace(g); g != "" {
			o.HostGroups = append(o.HostGroups, g)
		}
	}
	var err error
	if o.AdminToken, err = secret.FromFile(adminFile); err != nil {
		if _, writeErr := fmt.Fprintln(w, "setup-zabbix:", err); writeErr != nil {
			return 1
		}
		return 1
	}
	if o.StatusPassword, err = secret.FromFile(passFile); err != nil {
		if _, writeErr := fmt.Fprintln(w, "setup-zabbix:", err); writeErr != nil {
			return 1
		}
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := zabbixsetup.Run(ctx, o, w); err != nil {
		if _, writeErr := fmt.Fprintln(w, "setup-zabbix:", err); writeErr != nil {
			return 1
		}
		return 1
	}
	return 0
}
