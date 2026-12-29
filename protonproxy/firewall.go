package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// The program runs without admin rights. Only adding the firewall rule needs
// them, so it starts a short-lived elevated copy of itself to do that once.

const (
	ruleName     = "protonproxy"
	firewallFlag = "-firewall" // argument for the elevated copy
)

// ensureFirewallRule allows inbound TCP on port from the local subnet, on
// private networks only. Call it before listening, so Windows does not prompt.
func ensureFirewallRule(port string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if !ruleExists(exe, port) {
		fmt.Println("Adding a firewall rule (private networks, local subnet, port " + port + " only).")
		fmt.Println("Windows will ask for admin approval once.")
		quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
		script := "Start-Process -Wait -WindowStyle Hidden -Verb RunAs -FilePath " + quote(exe) +
			" -ArgumentList " + quote(firewallFlag) + "," + quote(port)
		_ = exec.Command("powershell", "-NoProfile", "-Command", script).Run()
		if !ruleExists(exe, port) {
			fmt.Println("WARNING: the firewall rule was not added, so your phone may not be able to connect.")
		}
	}
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"(Get-NetConnectionProfile).NetworkCategory").Output()
	if err == nil && strings.Contains(string(out), "Public") {
		fmt.Println("WARNING: a network is set to Public. If that is your home network, change it to")
		fmt.Println("Private in Windows network settings, or your phone will be blocked.")
	}
}

func ruleExists(exe, port string) bool {
	out, err := exec.Command("netsh", "advfirewall", "firewall", "show", "rule",
		"name="+ruleName, "verbose").Output()
	text := strings.ToLower(string(out))
	return err == nil && strings.Contains(text, strings.ToLower(exe)) &&
		strings.Contains(strings.Join(strings.Fields(text), " "), " "+port+" ")
}

// addFirewallRule runs in the elevated copy.
func addFirewallRule(port string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	netsh := func(args ...string) {
		_ = exec.Command("netsh", append([]string{"advfirewall", "firewall"}, args...)...).Run()
	}
	// Remove older rules for this exe, including any broad or blocking ones
	// created by the Windows pop-up.
	netsh("delete", "rule", "name=all", "dir=in", "program="+exe)
	netsh("add", "rule", "name="+ruleName, "dir=in", "action=allow", "program="+exe,
		"protocol=TCP", "localport="+port, "profile=private", "remoteip=localsubnet")
}
