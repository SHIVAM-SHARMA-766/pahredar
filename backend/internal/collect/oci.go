// Package collect refreshes inventory from the infrastructure itself. The OCI
// collector runs on a schedule (default every 24 hours): for every active
// compute asset whose identifier is an OCI instance OCID it sends a Run
// Command (installed packages, kernel, services, listening ports, pending
// updates), reads the output from Object Storage, reads the instance's
// network security rules, and writes it all back to the asset — new OS
// SBOM only when the package set changed. No SSH is involved.
package collect

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/db"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/oci"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/sbom"
	"github.com/SHIVAM-SHARMA-766/pahredar/backend/internal/syncer"
)

const Source = "oci"

// Script runs on the instance as the agent's unprivileged user; every
// command in it is read-only.
const Script = `echo '##KERNEL'; uname -r
echo '##OS'; . /etc/os-release; echo "$PRETTY_NAME"
echo '##UPTIME'; cut -d' ' -f1 /proc/uptime
echo '##REBOOT'; [ -f /var/run/reboot-required ] && echo yes || echo no
echo '##UPGRADABLE'; apt list --upgradable 2>/dev/null | tail -n +2 | wc -l
echo '##SERVICES'; systemctl list-units --type=service --state=running --no-legend --no-pager | awk '{print $1}'
echo '##LISTEN'; ss -Hltn | awk '{print $4}' | sort -u
echo '##PKGS'; dpkg-query -W -f='${Package}\t${Version}\t${Architecture}\t${db:Status-Status}\t${source:Package}\t${source:Version}\n'
echo '##END'`

type Collector struct {
	store     *db.Store
	runner    *syncer.Runner
	client    *oci.Client
	namespace string
	bucket    string
	wait      time.Duration
}

func NewOCI(store *db.Store, runner *syncer.Runner, client *oci.Client, namespace, bucket string) *Collector {
	return &Collector{store: store, runner: runner, client: client, namespace: namespace, bucket: bucket, wait: 10 * time.Minute}
}

func (c *Collector) Sync(ctx context.Context) error {
	return c.runner.Run(ctx, Source, func(context.Context) (string, error) { return "incremental", nil }, func(ctx context.Context, run *syncer.Run) error {
		targets, err := c.store.OCIComputeTargets(ctx)
		if err != nil {
			return err
		}
		byInstance := map[string][]db.Asset{}
		var order []string
		for _, a := range targets {
			if _, ok := byInstance[a.Value]; !ok {
				order = append(order, a.Value)
			}
			byInstance[a.Value] = append(byInstance[a.Value], a)
		}
		var failed []string
		for _, id := range order {
			n, err := c.collect(ctx, id, byInstance[id])
			if err != nil {
				slog.Warn("oci collect failed", "instance", id, "err", err)
				failed = append(failed, fmt.Sprintf("%s: %v", byInstance[id][0].Label, err))
				continue
			}
			run.Updated += n
		}
		if len(failed) > 0 {
			return errors.New(strings.Join(failed, "; "))
		}
		return nil
	})
}

// collect gathers one instance and updates every asset that records it.
func (c *Collector) collect(ctx context.Context, instanceID string, assets []db.Asset) (int, error) {
	inst, err := c.client.GetInstance(ctx, instanceID)
	if err != nil {
		return 0, fmt.Errorf("get instance: %w", err)
	}
	facts := map[string]any{"state": inst.LifecycleState, "shape": inst.Shape}
	if vnics, err := c.client.InstanceVNICs(ctx, inst.CompartmentID, instanceID); err == nil {
		c.network(ctx, vnics, facts)
	} else {
		slog.Warn("oci vnic read failed", "instance", instanceID, "err", err)
	}
	var pkgs []pkg
	if inst.LifecycleState == "RUNNING" {
		out, err := c.runCommand(ctx, inst)
		if err != nil {
			return 0, err
		}
		pkgs = parseHost(out, facts)
	}
	facts["collected_at"] = time.Now().UTC().Format(time.RFC3339)
	facts["collected_by"] = "OCI Run Command (pahredar-collector)"

	var sbomDoc []byte
	hash := ""
	if len(pkgs) > 0 {
		sbomDoc, hash = cycloneDX(inst.DisplayName, pkgs)
		facts["packages_hash"] = hash
	}
	n := 0
	for _, a := range assets {
		attrs := map[string]any{}
		_ = json.Unmarshal(a.Attrs, &attrs)
		prevHash, _ := attrs["packages_hash"].(string)
		delete(attrs, "observed")
		for k, v := range facts {
			attrs[k] = v
		}
		raw, _ := json.Marshal(attrs)
		doc := db.AssetDoc{AccountID: a.AccountID, Label: a.Label, Description: a.Description, Environment: a.Environment, Owner: a.Owner,
			Criticality: a.Criticality, Status: a.Status, Tags: a.Tags, Attrs: raw, Notes: a.Notes}
		if _, err := c.store.UpdateAssetDoc(ctx, a.ID, doc, "oci-collector"); err != nil {
			return n, err
		}
		if err := c.store.TouchAssetVerified(ctx, a.ID); err != nil {
			return n, err
		}
		if sbomDoc != nil && hash != prevHash {
			version := time.Now().UTC().Format("2006-01-02")
			if have, err := c.store.HasAssetSBOM(ctx, a.ID, version); err == nil && !have {
				aid := a.ID
				if _, err := sbom.Import(ctx, c.store, &http.Client{Timeout: 90 * time.Second}, sbomDoc, a.ClientID, &aid,
					inst.DisplayName+" OS packages", version, "OCI Run Command"); err != nil {
					slog.Warn("oci sbom import failed", "asset", a.ID, "err", err)
				}
			}
		}
		n++
	}
	return n, nil
}

func (c *Collector) runCommand(ctx context.Context, inst *oci.Instance) (string, error) {
	object := fmt.Sprintf("inventory/%s/%s.txt", inst.DisplayName, time.Now().UTC().Format("20060102T150405Z"))
	cmd, err := c.client.RunCommand(ctx, inst.CompartmentID, inst.ID, "pahredar-inventory", Script, c.namespace, c.bucket, object, 5*time.Minute)
	if err != nil {
		return "", fmt.Errorf("send command: %w", err)
	}
	deadline := time.Now().Add(c.wait)
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(10 * time.Second):
		}
		ex, err := c.client.CommandExecution(ctx, cmd, inst.ID)
		if err == nil {
			switch ex.LifecycleState {
			case "SUCCEEDED":
				body, err := c.client.GetObject(ctx, c.namespace, c.bucket, object)
				if err != nil {
					return "", fmt.Errorf("read output: %w", err)
				}
				return string(body), nil
			case "FAILED", "TIMED_OUT", "CANCELED":
				return "", fmt.Errorf("command %s on the instance", strings.ToLower(ex.LifecycleState))
			}
		}
		if time.Now().After(deadline) {
			_ = c.client.CancelCommand(ctx, cmd)
			return "", fmt.Errorf("the instance agent did not pick up the command within %s — is the Run Command plugin running and the instance in the pahredar-collect-targets dynamic group?", c.wait)
		}
	}
}

// network records the instance's IPs and every ingress rule that reaches
// it (NSGs on its VNICs and its subnets' security lists).
func (c *Collector) network(ctx context.Context, vnics []oci.VNIC, facts map[string]any) {
	ingress := []string{}
	open := []string{}
	var gaps []string
	for _, v := range vnics {
		if v.IsPrimary {
			facts["public_ip"], facts["private_ip"] = v.PublicIP, v.PrivateIP
		}
		for _, id := range v.NSGIDs {
			name, rules, err := c.client.NSG(ctx, id)
			if err != nil {
				gaps = append(gaps, "NSG "+id[len(id)-8:]+": "+err.Error())
				continue
			}
			for _, r := range rules {
				ingress = append(ingress, r.Text()+" (NSG "+name+")")
				if r.Source == "0.0.0.0/0" && r.Protocol != "1" {
					open = append(open, r.Text())
				}
			}
		}
		lists, err := c.client.SubnetSecurityLists(ctx, v.SubnetID)
		if err != nil {
			gaps = append(gaps, "security lists: "+err.Error())
		}
		if err == nil {
			for name, rules := range lists {
				for _, r := range rules {
					ingress = append(ingress, r.Text()+" (security list "+name+")")
					if r.Source == "0.0.0.0/0" && r.Protocol != "1" {
						open = append(open, r.Text())
					}
				}
			}
		}
	}
	sort.Strings(ingress)
	facts["ingress"] = ingress
	facts["open_to_internet"] = dedupe(open)
	// Say when the rules could not all be read, so a short list is not taken
	// for a closed host.
	facts["ingress_incomplete"] = gaps
}

type pkg struct{ name, version, src, srcVersion string }

// parseHost reads the script's sections into facts and returns the
// installed packages.
func parseHost(out string, facts map[string]any) []pkg {
	sections := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "##") {
			cur = strings.TrimPrefix(line, "##")
			continue
		}
		if cur != "" && strings.TrimSpace(line) != "" {
			sections[cur] = append(sections[cur], line)
		}
	}
	first := func(k string) string {
		if v := sections[k]; len(v) > 0 {
			return strings.TrimSpace(v[0])
		}
		return ""
	}
	var pkgs []pkg
	var kernels []string
	for _, l := range sections["PKGS"] {
		f := strings.Split(l, "\t")
		if len(f) != 6 || f[3] != "installed" {
			continue
		}
		p := pkg{name: f[0], version: f[1], src: f[4], srcVersion: f[5]}
		if p.src == "" {
			p.src, p.srcVersion = p.name, p.version
		}
		if p.srcVersion == "" {
			p.srcVersion = p.version
		}
		pkgs = append(pkgs, p)
		if strings.HasPrefix(p.name, "linux-image-") && len(p.name) > 12 && p.name[12] >= '0' && p.name[12] <= '9' {
			kernels = append(kernels, strings.TrimPrefix(p.name, "linux-image-"))
		}
	}
	sort.Strings(kernels)
	running := first("KERNEL")
	reboot := first("REBOOT") == "yes" || (len(kernels) > 0 && kernels[len(kernels)-1] != running)
	services := []string{}
	for _, s := range sections["SERVICES"] {
		s = strings.TrimSuffix(strings.TrimSpace(s), ".service")
		if s == "" || strings.HasPrefix(s, "getty") || strings.HasPrefix(s, "serial-getty") || strings.HasPrefix(s, "user@") || strings.HasPrefix(s, "systemd-") {
			continue
		}
		services = append(services, s)
	}
	has := func(name string) bool {
		for _, s := range services {
			if s == name {
				return true
			}
		}
		return false
	}
	listen := []string{}
	for _, l := range sections["LISTEN"] {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "127.") && !strings.HasPrefix(l, "[::1]") && !strings.HasPrefix(l, "127.0.0.53") {
			listen = append(listen, l)
		}
	}
	facts["kernel_running"] = running
	facts["kernels_installed"] = kernels
	facts["reboot_required"] = reboot
	facts["os"] = first("OS")
	if up, err := strconv.ParseFloat(first("UPTIME"), 64); err == nil {
		facts["uptime_days"] = int(up / 86400)
	}
	if n, err := strconv.Atoi(first("UPGRADABLE")); err == nil {
		facts["upgradable_packages"] = n
	}
	facts["running_services"] = services
	facts["listening_ports"] = dedupe(listen)
	facts["packages_installed"] = len(pkgs)
	facts["auto_updates"] = has("unattended-upgrades")
	facts["fail2ban"] = has("fail2ban")
	return pkgs
}

// cycloneDX builds an SBOM of the installed source packages (OSV's Ubuntu
// data is keyed by source package) and a hash of the package set.
func cycloneDX(host string, pkgs []pkg) ([]byte, string) {
	type key struct{ s, v string }
	bins := map[key][]string{}
	for _, p := range pkgs {
		k := key{p.src, p.srcVersion}
		bins[k] = append(bins[k], p.name)
	}
	keys := make([]key, 0, len(bins))
	for k := range bins {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].s < keys[j].s || (keys[i].s == keys[j].s && keys[i].v < keys[j].v) })
	comps := []map[string]any{}
	h := sha256.New()
	for _, k := range keys {
		sort.Strings(bins[k])
		fmt.Fprintf(h, "%s=%s\n", k.s, k.v)
		comps = append(comps, map[string]any{"type": "library", "name": k.s, "version": k.v,
			"purl":       "pkg:deb/ubuntu/" + k.s + "@" + k.v + "?distro=ubuntu-24.04",
			"properties": []map[string]string{{"name": "binary_packages", "value": strings.Join(bins[k], " ")}}})
	}
	doc, _ := json.Marshal(map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata": map[string]any{"timestamp": time.Now().UTC().Format(time.RFC3339), "tools": []map[string]string{{"name": "pahredar OCI collector (dpkg-query via Run Command)"}},
			"component": map[string]string{"type": "operating-system", "name": host}},
		"components": comps,
	})
	return doc, hex.EncodeToString(h.Sum(nil))[:16]
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
