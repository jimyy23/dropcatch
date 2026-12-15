package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"dropcatch/internal/domainutil"
	"dropcatch/internal/store"
)

// SrcCIRA is the direct .ca registry source.
const SrcCIRA = "cira"

// CIRA queries the .ca registry's own public endpoints (the ones behind
// cira.ca's search and WHOIS pages). Measured Dec 2026 from one IP: 200
// requests at 10 in parallel in about 1 s with no throttling, no rate-limit
// headers, ~50 ms per request, RDAP answers marked no-cache with a live
// database timestamp.
//
//   - availability: GET api.ca.fury.ca/api/domain/validate?domain=x.ca
//     {"statuses":["AVAILABLE"|"REGISTERED"|"BLOCKED"|"INVALID-..."]}.
//     It does not show the lifecycle: a pending-delete (TBR) name reads
//     REGISTERED.
//   - RDAP: rdap.ca.fury.ca/rdap/domain/x.ca, statuses incl. "pending delete",
//     dates and "last update of RDAP database"; 404 when free or blocked.
//
// Check asks validate (the availability verdict); RDAP adds the lifecycle
// and registration data when the name is not available.
type CIRA struct {
	validateURL string
	rdapBase    string
	http        *http.Client
	gate        *Gate
}

func NewCIRA(gap time.Duration) *CIRA {
	return &CIRA{
		validateURL: "https://api.ca.fury.ca/api/domain/validate",
		rdapBase:    "https://rdap.ca.fury.ca/rdap/",
		http:        &http.Client{Timeout: 15 * time.Second},
		gate:        NewGate(gap),
	}
}

func (c *CIRA) Name() string           { return SrcCIRA }
func (c *CIRA) Label() string          { return "CIRA direct" }
func (c *CIRA) SetGap(d time.Duration) { c.gate.SetGap(d) }

// IsCA reports whether a suffix belongs to CIRA (.ca only: provincial
// second-level names are no longer registrable).
func IsCA(suffix string) bool { return suffix == "ca" }

func (c *CIRA) Check(ctx context.Context, d domainutil.Name, prio bool) (o Observation) {
	o = Observation{Source: SrcCIRA, Via: "validate"}
	if !IsCA(d.Suffix) {
		o.Err = lerr(ErrUnsupported, "CIRA: only .ca")
		return o
	}
	if err := c.gate.Wait(ctx, prio); err != nil {
		o.Err = lerr(ErrBusy, "%v", err)
		return o
	}
	o.Start = time.Now()
	defer func() { o.Elapsed = time.Since(o.Start) }()
	st, raw, err := c.Validate(ctx, d.ASCII)
	o.Raw = raw
	if err != nil {
		o.Err = err
		return o
	}
	o.Status, o.Detail = st, ""
	if st != store.StatusRegistered {
		return o
	}
	// registered per validate: RDAP tells registered vs pending delete (TBR)
	r := c.RDAP(ctx, d.ASCII)
	o.Raw += "\n--- rdap\n" + r.Raw
	if r.Err == nil && r.Info != nil {
		o.Status, o.Info, o.Detail, o.Via = r.Status, r.Info, r.Detail, "validate+rdap"
	}
	return o
}

// Validate returns the registry's availability verdict.
func (c *CIRA) Validate(ctx context.Context, name string) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.validateURL+"?"+url.Values{"domain": {name}}.Encode(), nil)
	if err != nil {
		return "", "", lerr(ErrInvalid, "%v", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := c.http.Do(req)
	if err != nil {
		return "", "", lerr(ErrTransient, "CIRA validate: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	raw := fmt.Sprintf("HTTP %d\n%s", resp.StatusCode, body)
	switch {
	case resp.StatusCode == 429:
		return "", raw, &LookupError{Kind: ErrRateLimited, Msg: "CIRA validate HTTP 429", RetryAfter: time.Minute}
	case resp.StatusCode != 200:
		return "", raw, lerr(ErrTransient, "CIRA validate HTTP %d", resp.StatusCode)
	}
	st, err := parseCIRAValidate(body)
	return st, raw, err
}

func parseCIRAValidate(body []byte) (string, error) {
	var v struct {
		DomainName string   `json:"domainName"`
		Statuses   []string `json:"statuses"`
	}
	if err := json.Unmarshal(body, &v); err != nil || len(v.Statuses) == 0 {
		return "", lerr(ErrUnparsed, "CIRA validate: unexpected answer")
	}
	has := func(p string) bool {
		for _, s := range v.Statuses {
			if strings.HasPrefix(strings.ToUpper(s), p) {
				return true
			}
		}
		return false
	}
	switch {
	case has("INVALID"):
		return "", lerr(ErrInvalid, "CIRA: %s", strings.Join(v.Statuses, ", "))
	case has("REGISTERED"):
		return store.StatusRegistered, nil
	case has("BLOCKED"), has("RESERVED"):
		return store.StatusReserved, nil
	case has("AVAILABLE"):
		return store.StatusAvailable, nil
	}
	return "", lerr(ErrUnparsed, "CIRA validate: unknown status %s", strings.Join(v.Statuses, ", "))
}

// RDAP reads the registry record (lifecycle, dates, database time).
func (c *CIRA) RDAP(ctx context.Context, name string) (o Observation) {
	o = Observation{Source: SrcCIRA, Via: "rdap", Start: time.Now()}
	defer func() { o.Elapsed = time.Since(o.Start) }()
	req, err := http.NewRequestWithContext(ctx, "GET", c.rdapBase+"domain/"+url.PathEscape(name), nil)
	if err != nil {
		o.Err = lerr(ErrInvalid, "%v", err)
		return o
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := c.http.Do(req)
	if err != nil {
		o.Err = lerr(ErrTransient, "CIRA RDAP: %v", err)
		return o
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	o.Raw = fmt.Sprintf("HTTP %d\n%s", resp.StatusCode, body)
	switch resp.StatusCode {
	case 200:
	case 404:
		// free or blocked: validate tells which; weak on its own
		o.Status, o.Weak = store.StatusAvailable, true
		return o
	case 429:
		o.Err = &LookupError{Kind: ErrRateLimited, Msg: "CIRA RDAP HTTP 429", RetryAfter: time.Minute}
		return o
	default:
		o.Err = lerr(ErrTransient, "CIRA RDAP HTTP %d", resp.StatusCode)
		return o
	}
	o.Status, o.Info, o.Err = parseRDAP(body)
	if o.Info != nil {
		o.Info.Source = "rdap"
		o.Info.WhoisServer = "rdap.ca.fury.ca"
		o.Detail = strings.Join(o.Info.Statuses, ", ")
	}
	return o
}
