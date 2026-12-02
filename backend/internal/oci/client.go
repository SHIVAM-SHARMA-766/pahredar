// Package oci is a small Oracle Cloud API client: request signing (OCI's
// HTTP signature, RSA-SHA256) and the handful of calls the inventory
// collector needs — Run Command, Object Storage reads, and instance, VNIC
// and network security rule reads. The full SDK is not worth its size here.
package oci

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Config identifies an API-key user.
type Config struct {
	Tenancy     string
	User        string
	Fingerprint string
	Region      string
	PrivateKey  string // PEM (PKCS#1 or PKCS#8)
}

func (c Config) Valid() bool {
	return c.Tenancy != "" && c.User != "" && c.Fingerprint != "" && c.Region != "" && c.PrivateKey != ""
}

type Client struct {
	cfg  Config
	key  *rsa.PrivateKey
	http *http.Client
}

func New(cfg Config) (*Client, error) {
	block, _ := pem.Decode([]byte(cfg.PrivateKey))
	if block == nil {
		return nil, errors.New("oci: private key is not PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return nil, errors.New("oci: private key is not RSA")
		}
		key = rk
	} else {
		return nil, fmt.Errorf("oci: parse private key: %w", err)
	}
	return &Client{cfg: cfg, key: key, http: &http.Client{Timeout: 60 * time.Second}}, nil
}

func (c *Client) iaas(path string) string {
	return "https://iaas." + c.cfg.Region + ".oraclecloud.com" + path
}

func (c *Client) objectStorage(path string) string {
	return "https://objectstorage." + c.cfg.Region + ".oraclecloud.com" + path
}

// sign adds OCI's HTTP signature to req (body already set for writes).
func (c *Client) sign(req *http.Request, body []byte) error {
	req.Header.Set("date", time.Now().UTC().Format(http.TimeFormat))
	req.Header.Set("host", req.URL.Host)
	headers := []string{"date", "(request-target)", "host"}
	if req.Method == http.MethodPost || req.Method == http.MethodPut || req.Method == http.MethodPatch {
		sum := sha256.Sum256(body)
		req.Header.Set("x-content-sha256", base64.StdEncoding.EncodeToString(sum[:]))
		req.Header.Set("content-length", strconv.Itoa(len(body)))
		if req.Header.Get("content-type") == "" {
			req.Header.Set("content-type", "application/json")
		}
		headers = append(headers, "content-length", "content-type", "x-content-sha256")
	}
	var b strings.Builder
	for i, h := range headers {
		if i > 0 {
			b.WriteString("\n")
		}
		if h == "(request-target)" {
			b.WriteString("(request-target): " + strings.ToLower(req.Method) + " " + req.URL.RequestURI())
		} else {
			b.WriteString(h + ": " + req.Header.Get(h))
		}
	}
	digest := sha256.Sum256([]byte(b.String()))
	sig, err := rsa.SignPKCS1v15(rand.Reader, c.key, crypto.SHA256, digest[:])
	if err != nil {
		return err
	}
	req.Header.Set("authorization", fmt.Sprintf(`Signature version="1",keyId="%s/%s/%s",algorithm="rsa-sha256",headers="%s",signature="%s"`,
		c.cfg.Tenancy, c.cfg.User, c.cfg.Fingerprint, strings.Join(headers, " "), base64.StdEncoding.EncodeToString(sig)))
	return nil
}

// Error is a non-2xx response from OCI.
type Error struct {
	Status  int
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("oci: %d %s: %s", e.Status, e.Code, e.Message) }

func (c *Client) do(ctx context.Context, method, u string, in, out any) ([]byte, error) {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if err := c.sign(req, body); err != nil {
		return nil, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 != 2 {
		e := &Error{Status: resp.StatusCode}
		_ = json.Unmarshal(raw, e)
		return nil, e
	}
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			return nil, err
		}
	}
	return raw, nil
}

// --- Run Command -------------------------------------------------------------

// RunCommand sends a shell script to one instance; the agent writes its
// output to bucket/object. It returns the command OCID.
func (c *Client) RunCommand(ctx context.Context, compartment, instance, name, script, namespace, bucket, object string, timeout time.Duration) (string, error) {
	in := map[string]any{
		"compartmentId":             compartment,
		"displayName":               name,
		"executionTimeOutInSeconds": int(timeout.Seconds()),
		"target":                    map[string]string{"instanceId": instance},
		"content": map[string]any{
			"source": map[string]string{"sourceType": "TEXT", "text": script},
			"output": map[string]string{"outputType": "OBJECT_STORAGE_TUPLE", "namespaceName": namespace, "bucketName": bucket, "objectName": object},
		},
	}
	var out struct {
		ID string `json:"id"`
	}
	_, err := c.do(ctx, http.MethodPost, c.iaas("/20180530/instanceAgentCommands"), in, &out)
	return out.ID, err
}

// Execution is the state of a command on one instance.
type Execution struct {
	LifecycleState string `json:"lifecycleState"` // ACCEPTED, IN_PROGRESS, SUCCEEDED, FAILED, TIMED_OUT, CANCELED
	DeliveryState  string `json:"deliveryState"`
	ExitCode       *int   `json:"exitCode"`
}

func (c *Client) CommandExecution(ctx context.Context, command, instance string) (*Execution, error) {
	var out Execution
	_, err := c.do(ctx, http.MethodGet, c.iaas("/20180530/instanceAgentCommands/"+command+"/status?instanceId="+url.QueryEscape(instance)), nil, &out)
	return &out, err
}

// CancelCommand stops a command that was never picked up.
func (c *Client) CancelCommand(ctx context.Context, command string) error {
	_, err := c.do(ctx, http.MethodDelete, c.iaas("/20180530/instanceAgentCommands/"+command), nil, nil)
	return err
}

// GetObject reads one object.
func (c *Client) GetObject(ctx context.Context, namespace, bucket, object string) ([]byte, error) {
	return c.do(ctx, http.MethodGet, c.objectStorage("/n/"+namespace+"/b/"+bucket+"/o/"+url.PathEscape(object)), nil, nil)
}

// --- compute and network ---------------------------------------------------------

type Instance struct {
	ID             string `json:"id"`
	DisplayName    string `json:"displayName"`
	CompartmentID  string `json:"compartmentId"`
	LifecycleState string `json:"lifecycleState"`
	Shape          string `json:"shape"`
	TimeCreated    string `json:"timeCreated"`
}

func (c *Client) GetInstance(ctx context.Context, id string) (*Instance, error) {
	var out Instance
	_, err := c.do(ctx, http.MethodGet, c.iaas("/20160918/instances/"+id), nil, &out)
	return &out, err
}

type VNIC struct {
	ID        string   `json:"id"`
	PublicIP  string   `json:"publicIp"`
	PrivateIP string   `json:"privateIp"`
	SubnetID  string   `json:"subnetId"`
	NSGIDs    []string `json:"nsgIds"`
	IsPrimary bool     `json:"isPrimary"`
}

// InstanceVNICs returns the attached VNICs of an instance.
func (c *Client) InstanceVNICs(ctx context.Context, compartment, instance string) ([]VNIC, error) {
	var atts []struct {
		VnicID         string `json:"vnicId"`
		LifecycleState string `json:"lifecycleState"`
	}
	if _, err := c.do(ctx, http.MethodGet, c.iaas("/20160918/vnicAttachments?compartmentId="+url.QueryEscape(compartment)+"&instanceId="+url.QueryEscape(instance)), nil, &atts); err != nil {
		return nil, err
	}
	out := []VNIC{}
	for _, a := range atts {
		if a.LifecycleState != "ATTACHED" {
			continue
		}
		var v VNIC
		if _, err := c.do(ctx, http.MethodGet, c.iaas("/20160918/vnics/"+a.VnicID), nil, &v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// Rule is one ingress rule, from an NSG or a subnet security list.
type Rule struct {
	Direction   string `json:"direction"`
	Protocol    string `json:"protocol"`
	Source      string `json:"source"`
	Description string `json:"description"`
	TCPOptions  *struct {
		DestinationPortRange *struct {
			Min int `json:"min"`
			Max int `json:"max"`
		} `json:"destinationPortRange"`
	} `json:"tcpOptions"`
	UDPOptions *struct {
		DestinationPortRange *struct {
			Min int `json:"min"`
			Max int `json:"max"`
		} `json:"destinationPortRange"`
	} `json:"udpOptions"`
}

// Text renders a rule as "tcp/22 from 0.0.0.0/0".
func (r Rule) Text() string {
	proto := map[string]string{"6": "tcp", "17": "udp", "1": "icmp", "all": "all"}[r.Protocol]
	if proto == "" {
		proto = r.Protocol
	}
	port := "any"
	if r.TCPOptions != nil && r.TCPOptions.DestinationPortRange != nil {
		port = portRange(r.TCPOptions.DestinationPortRange.Min, r.TCPOptions.DestinationPortRange.Max)
	} else if r.UDPOptions != nil && r.UDPOptions.DestinationPortRange != nil {
		port = portRange(r.UDPOptions.DestinationPortRange.Min, r.UDPOptions.DestinationPortRange.Max)
	}
	return proto + "/" + port + " from " + r.Source
}

func portRange(a, b int) string {
	if a == b {
		return strconv.Itoa(a)
	}
	return fmt.Sprintf("%d-%d", a, b)
}

// NSG returns a network security group's name and its ingress rules.
func (c *Client) NSG(ctx context.Context, id string) (string, []Rule, error) {
	var g struct {
		DisplayName string `json:"displayName"`
	}
	if _, err := c.do(ctx, http.MethodGet, c.iaas("/20160918/networkSecurityGroups/"+id), nil, &g); err != nil {
		return "", nil, err
	}
	var rules []Rule
	if _, err := c.do(ctx, http.MethodGet, c.iaas("/20160918/networkSecurityGroups/"+id+"/securityRules?direction=INGRESS"), nil, &rules); err != nil {
		return "", nil, err
	}
	return g.DisplayName, rules, nil
}

// SubnetSecurityLists returns the ingress rules of a subnet's security lists, by list name.
func (c *Client) SubnetSecurityLists(ctx context.Context, subnet string) (map[string][]Rule, error) {
	var s struct {
		SecurityListIDs []string `json:"securityListIds"`
	}
	if _, err := c.do(ctx, http.MethodGet, c.iaas("/20160918/subnets/"+subnet), nil, &s); err != nil {
		return nil, err
	}
	out := map[string][]Rule{}
	for _, id := range s.SecurityListIDs {
		var l struct {
			DisplayName  string `json:"displayName"`
			IngressRules []Rule `json:"ingressSecurityRules"`
		}
		if _, err := c.do(ctx, http.MethodGet, c.iaas("/20160918/securityLists/"+id), nil, &l); err != nil {
			return nil, err
		}
		out[l.DisplayName] = l.IngressRules
	}
	return out, nil
}
