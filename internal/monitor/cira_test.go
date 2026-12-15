package monitor

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"dropcatch/internal/domainutil"
	"dropcatch/internal/store"
)

func TestParseCIRAValidate(t *testing.T) {
	cases := []struct {
		body string
		want string
		kind ErrKind
	}{
		{`{"domainName":"google.ca","statuses":["REGISTERED"]}`, store.StatusRegistered, ErrNone},
		{`{"domainName":"x.ca","statuses":["AVAILABLE"]}`, store.StatusAvailable, ErrNone},
		{`{"domainName":"xn--caf-dma.ca","statuses":["AVAILABLE","BUNDLE"]}`, store.StatusAvailable, ErrNone},
		{`{"domainName":"nic.ca","statuses":["BLOCKED"]}`, store.StatusReserved, ErrNone},
		{`{"domainName":"bad_name.ca","statuses":["INVALID - Domain name contains invalid characters"]}`, "", ErrInvalid},
		{`{"domainName":"x.ca","statuses":[]}`, "", ErrUnparsed},
		{`<html>`, "", ErrUnparsed},
	}
	for _, c := range cases {
		st, err := parseCIRAValidate([]byte(c.body))
		if st != c.want || KindOf(err) != c.kind {
			t.Errorf("%s => %q %v", c.body, st, err)
		}
	}
}

// validate says REGISTERED for a TBR name; RDAP adds "pending delete".
func TestCIRACheckLifecycle(t *testing.T) {
	validate := map[string]string{"green.ca": "REGISTERED", "free.ca": "AVAILABLE", "google.ca": "REGISTERED"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/domain/validate") {
			d := r.URL.Query().Get("domain")
			io.WriteString(w, `{"domainName":"`+d+`","statuses":["`+validate[d]+`"]}`)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, "/rdap/domain/") {
		case "green.ca":
			io.WriteString(w, `{"ldhName":"green.ca","status":["pending delete","server hold"],"events":[{"eventAction":"registration","eventDate":"2000-10-26T14:18:49Z"},{"eventAction":"expiration","eventDate":"2026-10-01T04:00:00Z"},{"eventAction":"last update of RDAP database","eventDate":"2026-12-14T23:57:31Z"}]}`)
		case "google.ca":
			io.WriteString(w, `{"ldhName":"google.ca","status":["client delete prohibited"],"events":[{"eventAction":"registration","eventDate":"2000-10-04T02:21:23Z"}]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := NewCIRA(0)
	c.validateURL, c.rdapBase = srv.URL+"/api/domain/validate", srv.URL+"/rdap/"
	for name, want := range map[string]string{"green.ca": store.StatusPendingDelete, "free.ca": store.StatusAvailable, "google.ca": store.StatusRegistered} {
		d, _ := domainutil.Parse(name)
		o := c.Check(context.Background(), d, false)
		if o.Err != nil || o.Status != want {
			t.Fatalf("%s: %s %v", name, o.Status, o.Err)
		}
		if want == store.StatusPendingDelete && (o.Info == nil || !o.Info.Snapshot.Equal(time.Date(2026, 12, 14, 23, 57, 31, 0, time.UTC))) {
			t.Fatalf("snapshot time must come from RDAP: %+v", o.Info)
		}
		if want == store.StatusAvailable && o.Weak {
			t.Fatal("validate's AVAILABLE is authoritative, not weak")
		}
	}
	d, _ := domainutil.Parse("google.com")
	if o := c.Check(context.Background(), d, false); KindOf(o.Err) != ErrUnsupported {
		t.Fatal("only .ca")
	}
}

// Live, read-only:
//
//	LIVE_CIRA=1 go test ./internal/monitor -run LiveCIRA -v
func TestLiveCIRA(t *testing.T) {
	if os.Getenv("LIVE_CIRA") != "1" {
		t.Skip("set LIVE_CIRA=1")
	}
	c := NewCIRA(0)
	for _, n := range []string{"google.ca", "green.ca", "nic.ca", "zzqx-dropcatch-free-7.ca"} {
		d, _ := domainutil.Parse(n)
		o := c.Check(context.Background(), d, false)
		snap := ""
		if o.Info != nil {
			snap = o.Info.Snapshot.Format(time.RFC3339)
		}
		t.Logf("%-26s %-15s via=%-14s snap=%s err=%v (%s)", n, o.Status, o.Via, snap, o.Err, o.Elapsed.Round(time.Millisecond))
	}
}
