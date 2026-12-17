package registrar

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"dropcatch/internal/config"
)

func TestDynadotSignatureAndOutcomes(t *testing.T) {
	var gotSig, gotReq, gotBody, gotPath string
	status := 409
	body := `{"code":409,"message":"Conflict","error":{"description":"The domain is not available"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig, gotReq, gotPath = r.Header.Get("X-Signature"), r.Header.Get("X-Request-ID"), r.URL.RequestURI()
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(status)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	d := NewDynadot(config.Dynadot{APIKey: "KEY", APISecret: "SECRET", ContactID: "123", Privacy: "full", Currency: "usd"}, config.Contact{}, false)
	d.base = srv.URL

	res := d.Register(context.Background(), "example.com")
	if res.Outcome != Unavailable {
		t.Fatalf("409 not available => %s", res.Outcome)
	}
	m := hmac.New(sha256.New, []byte("SECRET"))
	_ = gotReq
	m.Write([]byte("KEY\n" + gotPath + "\n\n" + gotBody)) // empty request-id line, as the live API requires
	if gotSig != base64.StdEncoding.EncodeToString(m.Sum(nil)) {
		t.Fatal("X-Signature does not match the documented scheme")
	}
	var parsed map[string]map[string]any
	json.Unmarshal([]byte(gotBody), &parsed)
	if parsed["domain"]["registrant_contact_id"] != float64(123) || parsed["domain"]["duration"] != float64(1) {
		t.Fatalf("body: %s", gotBody)
	}
	var top map[string]any
	json.Unmarshal([]byte(gotBody), &top)
	if top["currency"] != "USD" {
		t.Fatalf("register needs an upper-case currency (live API rejects \"usd\"): %v", top["currency"])
	}
	// the live 400 for a bad parameter is permanent
	status, body = 400, `{"code":400,"message":"Bad Request","error":{"description":"Invalid value for parameter 'currency'. Expected one of the supported values, but received a string value."}}`
	if res := d.Register(context.Background(), "example.com"); res.Outcome != Fatal {
		t.Fatalf("400 invalid parameter => %s", res.Outcome)
	}

	status, body = 402, `{"code":402,"message":"Payment Required","error":{"description":"Insufficient funds."}}`
	if res := d.Register(context.Background(), "example.com"); res.Outcome != Fatal {
		t.Fatalf("402 => %s", res.Outcome)
	}
	status, body = 200, `{"code":200,"message":"Success","data":{"domain_name":"example.com","expiration_date":"1458379145266"}}`
	if res := d.Register(context.Background(), "example.com"); res.Outcome != Success {
		t.Fatalf("200 => %s", res.Outcome)
	}
	status, body = 429, `{"code":429,"message":"Too Many Requests","error":{"description":"Too many requests."}}`
	if res := d.Register(context.Background(), "example.com"); res.Outcome != RateLimited {
		t.Fatalf("429 => %s", res.Outcome)
	}
	// search: available is documented as Boolean but the example shows "No"
	status, body = 200, `{"code":200,"message":"Success","data":{"domain_name":"example.com","available":"No","premium":"yes"}}`
	a, err := d.Check(context.Background(), "example.com")
	if err != nil || a.Available || !a.Premium {
		t.Fatalf("search parse: %+v %v", a, err)
	}
	if gotSig != "" {
		t.Fatal("search must not be signed")
	}
}

func TestPorkbunCostInCents(t *testing.T) {
	var createBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "pk" || r.Header.Get("X-Secret-API-Key") != "sk" {
			t.Errorf("missing auth headers")
		}
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		switch {
		case strings.HasPrefix(r.URL.Path, "/domain/create/") && b["dryRun"] == true && b["cost"] == float64(0):
			io.WriteString(w, `{"status":"SUCCESS","dryRun":true,"wouldSucceed":true,"cost":973}`)
		case strings.HasPrefix(r.URL.Path, "/domain/create/"):
			createBody = b
			io.WriteString(w, `{"status":"SUCCESS","domain":"example.com","cost":973,"orderId":12345678}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	p := NewPorkbun(config.Porkbun{APIKey: "pk", SecretKey: "sk"}, false)
	p.base = srv.URL
	res := p.Register(context.Background(), "example.com")
	if res.Outcome != Success || res.Ref != "12345678" {
		t.Fatalf("result: %+v", res)
	}
	if createBody["cost"] != float64(973) || createBody["agreeToTerms"] != "yes" {
		t.Fatalf("create body: %v", createBody)
	}
}

func TestPorkbunErrors(t *testing.T) {
	code, body := 200, ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		if b["dryRun"] == true {
			io.WriteString(w, `{"status":"SUCCESS","dryRun":true,"cost":973}`)
			return
		}
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(code)
		io.WriteString(w, body)
	}))
	defer srv.Close()
	p := NewPorkbun(config.Porkbun{APIKey: "pk", SecretKey: "sk"}, false)
	p.base = srv.URL
	for _, c := range []struct {
		code int
		body string
		want Outcome
	}{
		{400, `{"status":"ERROR","code":"DOMAIN_NOT_AVAILABLE","message":"Domain is not available."}`, Unavailable},
		{400, `{"status":"ERROR","code":"INSUFFICIENT_FUNDS","message":"no money"}`, Fatal},
		{429, `{"status":"ERROR","code":"RATE_LIMIT_EXCEEDED","message":"slow down"}`, RateLimited},
		{200, `{"status":"ERROR","code":"RATE_LIMIT_EXCEEDED","message":"slow down","ttlRemaining":3}`, RateLimited},
	} {
		code, body = c.code, c.body
		if res := p.Register(context.Background(), "example.com"); res.Outcome != c.want {
			t.Errorf("%s => %s, want %s", c.body, res.Outcome, c.want)
		}
	}
}

func TestCloudflareCheck(t *testing.T) {
	resp := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || !strings.HasSuffix(r.URL.Path, "/accounts/acc/registrar/domain-check") {
			t.Errorf("bad request %s", r.URL.Path)
		}
		io.WriteString(w, resp)
	}))
	defer srv.Close()
	f := NewCloudflare(config.Cloudflare{APIToken: "tok", AccountID: "acc"}, false)
	f.base = srv.URL
	resp = `{"success":true,"errors":[],"result":{"domains":[{"name":"a.com","registrable":true,"tier":"standard","pricing":{"currency":"USD","registration_cost":"8.57"}}]}}`
	if a, err := f.Check(context.Background(), "a.com"); err != nil || !a.Available || a.Premium {
		t.Fatalf("%+v %v", a, err)
	}
	resp = `{"success":true,"errors":[],"result":{"domains":[{"name":"mybrand.uk","reason":"extension_not_supported_via_api","registrable":false}]}}`
	if _, err := f.Check(context.Background(), "mybrand.uk"); err != ErrUnsupported {
		t.Fatalf("want unsupported, got %v", err)
	}
}

func TestCloudflareRegisterAsync(t *testing.T) {
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			w.WriteHeader(202)
			io.WriteString(w, `{"success":true,"errors":[],"result":{"completed":false,"state":"in_progress","links":{"self":"/accounts/acc/registrar/registrations/a.com/registration-status"}}}`)
			return
		}
		polls++
		io.WriteString(w, `{"success":true,"errors":[],"result":{"completed":true,"state":"succeeded","links":{"self":"/accounts/acc/registrar/registrations/a.com/registration-status"}}}`)
	}))
	defer srv.Close()
	f := NewCloudflare(config.Cloudflare{APIToken: "tok", AccountID: "acc"}, false)
	f.base = srv.URL
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if res := f.Register(ctx, "a.com"); res.Outcome != Success || polls == 0 {
		t.Fatalf("%+v polls=%d", res, polls)
	}
}

// Responses below were captured from https://testapi.internet.bs on 2026-11-22.
func TestInternetBSRealResponses(t *testing.T) {
	resp := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if r.Form.Get("ApiKey") != "k" || r.Form.Get("ResponseFormat") != "JSON" {
			t.Errorf("bad params")
		}
		io.WriteString(w, resp)
	}))
	defer srv.Close()
	b := NewInternetBS(config.InternetBS{APIKey: "k", Password: "p", CloneContactsFrom: "mine.com"}, config.Contact{}, false)
	b.base = srv.URL

	resp = `{"transactid":"10104348a468f76e94ac88d79d1d71dc","status":"UNAVAILABLE","domain":"example.com","minregperiod":"1Y","maxregperiod":"10Y","registrarlockallowed":"YES","privatewhoisallowed":"YES","realtimeregistration":"YES","price":{"ispremium":"NO"}}`
	if a, err := b.Check(context.Background(), "example.com"); err != nil || a.Available || a.Premium {
		t.Fatalf("UNAVAILABLE: %+v %v", a, err)
	}
	resp = `{"transactid":"f4936a25ccb3c081105ffeec1745bd55","status":"FAILURE","domain":"foobar123zqx.com","minregperiod":"1Y","price":{"ispremium":"NO"}}`
	if _, err := b.Check(context.Background(), "foobar123zqx.com"); err == nil {
		t.Fatal("FAILURE must not read as available or unavailable")
	}
	resp = `{"transactid":"3060f7522d55f190e82931da96ac70de","status":"FAILURE","message":"Unexpected ERROR: Tech department has been notified!","code":107015}`
	if _, err := b.Check(context.Background(), "example.co"); err == nil || err == ErrUnsupported {
		t.Fatalf("107015 is a transient error, got %v", err)
	}

	cases := []struct {
		body string
		want Outcome
	}{
		{`{"transactid":"1a2a","status":"FAILURE","product":[{"status":"FAILURE","message":"Domain \"x.com\" is not available for registration","code":100017}]}`, Unavailable},
		{`{"transactid":"a44c","status":"FAILURE","message":"Invalid value \"test@example.com\" for parameter \"registrant_email\"!","code":100002,"details":[{"field":"registrant_email","val":"test@example.com","error":"This email has been previously been used ... not been verified."}]}`, Fatal},
		{`{"transactid":"fb02","status":"FAILURE","message":"Required parameter \"registrant_email\" missing!","code":100003,"details":[{"field":"registrant_email","val":null,"error":"Please populate this field"}]}`, Fatal},
		{`{"transactid":"33e4","status":"FAILURE","message":"Permission denied! \"x.com\" permission is not granted.","code":100005}`, Fatal},
		{`{"transactid":"49e3","status":"FAILURE","message":"Invalid API key and\/or Password","code":107002}`, Fatal},
		{`{"transactid":"eda5","status":"FAILURE","message":"Unexpected ERROR: Tech department has been notified!","code":107015}`, Retryable},
		{`{"transactid":"4448","status":"FAILURE","message":"Invalid value \"US\" for parameter \"registrant_countrycode\"!","code":100002,"details":[{"field":"registrant_countrycode","val":"US","error":"European citizenship is required"}]}`, Fatal},
		// documented success shapes (PDF): flat product_0_* (TEXT) and status SUCCESS
		{`{"transactid":"820b","status":"SUCCESS","currency":"USD","price":13.9,"product":[{"status":"SUCCESS","domain":"example.com","price":13.9,"expiration":"2010/04/02"}]}`, Success},
		{`{"transactid":"x","status":"PENDING"}`, Pending},
	}
	for _, c := range cases {
		resp = c.body
		res := b.Register(context.Background(), "x.com")
		if res.Outcome != c.want {
			t.Errorf("%s\n=> %s (%s), want %s", c.body, res.Outcome, res.Message, c.want)
		}
	}
	resp = cases[1].body
	if res := b.Register(context.Background(), "x.com"); !strings.Contains(res.Message, "registrant_email") || !strings.Contains(res.Message, "100002") {
		t.Errorf("field errors and code should be in the message: %q", res.Message)
	}
}

func TestNetimSessionAndCheck(t *testing.T) {
	sessions := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/session/" && r.Method == "POST":
			if u, p, ok := r.BasicAuth(); !ok || u != "ID" || p != "PW" {
				w.WriteHeader(401)
				return
			}
			sessions++
			io.WriteString(w, `{"access_token":"tok"}`)
		case strings.HasSuffix(r.URL.Path, "/check/"):
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(401)
				return
			}
			io.WriteString(w, `[{"domain":"example.lu","result":"AVAILABLE","reason":""}]`)
		case r.Method == "POST":
			io.WriteString(w, `{"ID_OPE":5416,"STATUS":"Pending","MESSAGE":"","TYPE":"domainCreate"}`)
		}
	}))
	defer srv.Close()
	n := NewNetim(config.Netim{ID: "ID", Password: "PW", OwnerID: "OW1", AdminID: "ID", TechID: "ID", BillID: "ID"}, false)
	n.base = srv.URL
	a, err := n.Check(context.Background(), "example.lu")
	if err != nil || !a.Available {
		t.Fatalf("%+v %v", a, err)
	}
	if res := n.Register(context.Background(), "example.lu"); res.Outcome != Pending || res.Ref != "5416" {
		t.Fatalf("%+v", res)
	}
	if sessions != 1 {
		t.Fatalf("session should be reused, opened %d", sessions)
	}
}

// Shapes from https://regery.com/partnership/api/ and the live test-mode API (2026-11-22).
func TestRegeryAPI(t *testing.T) {
	var contactBody, regBody map[string]any
	contactCalls, balanceCalls := 0, 0
	check := `{"domain":"x-TOKEN.com","source":"dns","result":"available","premium":null}`
	regStatus, regResp := 200, `{"pending":false}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "TST_KEY:SECRET" || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("auth/content-type headers: %q %q", r.Header.Get("Authorization"), r.Header.Get("Content-Type"))
		}
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/availability"):
			if !strings.Contains(r.URL.Path, "TOKEN") {
				w.WriteHeader(403)
				io.WriteString(w, `{"code":"wrongApiKeyMode","message":"Test modes of API key and entity do not match","type":"apiGateway"}`)
				return
			}
			io.WriteString(w, check)
		case r.Method == "POST" && r.URL.Path == "/v1/contacts":
			contactCalls++
			json.NewDecoder(r.Body).Decode(&contactBody)
			io.WriteString(w, `{"id":"BFXLWC82L2"}`)
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/domains/"):
			json.NewDecoder(r.Body).Decode(&regBody)
			w.WriteHeader(regStatus)
			io.WriteString(w, regResp)
		case r.Method == "GET" && r.URL.Path == "/v1/account/balance":
			balanceCalls++
			io.WriteString(w, `15.11`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ct := config.Contact{FirstName: "John", LastName: "Doe", Email: "j@example.com", Phone: "+1.5555555555", Street: "Wall Street 1", City: "New York", State: "NY", PostalCode: "10005", Country: "US"}
	r := NewRegery(config.Regery{APIKey: "TST_KEY", APISecret: "SECRET", TestPhone: "+1586.619914145"}, ct, false)
	r.base = srv.URL
	ctx := context.Background()
	if !r.TestMode() {
		t.Fatal("TST_ key should be test mode")
	}

	for body, want := range map[string]bool{
		`{"domain":"a-TOKEN.com","source":"dns","result":"available","premium":null}`:      true,
		`{"domain":"xna-TOKEN.com","source":"dns","result":"notAvailable","premium":null}`: false,
		`{"domain":"a-TOKEN.com","result":"internal","premium":null}`:                      false,
		`{"domain":"a-TOKEN.com","result":"restricted","premium":false}`:                   false,
	} {
		check = body
		a, err := r.Check(ctx, "a-TOKEN.com")
		if err != nil || a.Available != want {
			t.Errorf("%s => %+v %v", body, a, err)
		}
	}
	check = `{"domain":"abc-TOKEN.zzzz","source":"dns","result":"notSupported","premium":null}`
	if _, err := r.Check(ctx, "abc-TOKEN.zzzz"); err != ErrUnsupported {
		t.Errorf("notSupported => %v", err)
	}
	if _, err := r.Check(ctx, "example.com"); err != ErrUnsupported {
		t.Errorf("wrongApiKeyMode (real name with a test key) => %v", err)
	}
	check = `{"domain":"a-TOKEN.com","result":"rateLimit"}`
	if _, err := r.Check(ctx, "a-TOKEN.com"); err == nil {
		t.Error("rateLimit must be an error")
	} else if _, ok := err.(*RateError); !ok {
		t.Errorf("rateLimit => %T", err)
	}

	for i := 0; i < 3; i++ {
		if b, err := r.Balances(ctx); err != nil || len(b) != 1 || b[0].Amount != "15.11" {
			t.Errorf("balance %v %v", b, err)
		}
	}
	if balanceCalls != 1 {
		t.Errorf("balance must be cached (API allows 4/hour), called %d times", balanceCalls)
	}

	res := r.Register(ctx, "dctest-TOKEN.com")
	if res.Outcome != Success {
		t.Fatalf("register: %+v", res)
	}
	d := contactBody["details"].(map[string]any)
	if d["state"] != "US_NY" || d["phoneNumber"] != "+1586.619914145" || d["countryCode"] != "US" || d["address1"] != "Wall Street 1" || d["zip"] != "10005" {
		t.Errorf("contact details (state must be US_NY, test phone in test mode): %v", d)
	}
	if !strings.Contains(fmt.Sprint(contactBody["name"]), "US_NY") {
		t.Errorf("contact name should encode the region: %v", contactBody["name"])
	}
	if regBody["period"] != float64(1) || regBody["autoRenew"] != false || regBody["contacts"].(map[string]any)["registrant"] != "BFXLWC82L2" || regBody["nameservers"].(map[string]any)["provider"] != "basic" {
		t.Errorf("register body: %v", regBody)
	}
	regResp = `{"pending":true}`
	if res := r.Register(ctx, "dctest-TOKEN.com"); res.Outcome != Pending {
		t.Errorf("pending => %s", res.Outcome)
	}
	if contactCalls != 1 {
		t.Errorf("contact should be saved once and reused, saved %d times", contactCalls)
	}
	for _, c := range []struct {
		status int
		body   string
		want   Outcome
	}{
		{500, `{"code":"objectExists","message":"domain 'dctest-TOKEN.com' already exists","type":"domains"}`, Unavailable},
		{400, `{"parameter":"registrant.state","value":null,"rules":{},"code":"valueRequired","message":"Contact field value is required: registrant.state for x.com","type":"validation"}`, Fatal},
		{400, `{"parameter":"registrant.state","value":"ON","rules":{"country":"CA"},"code":"valueInvalid","message":"Contact field value must represent valid state/province code for the country","type":"validation"}`, Fatal},
		{403, `{"code":"wrongApiKeyMode","message":"Test modes of API key and entity do not match","type":"apiGateway"}`, Fatal},
		{429, `{"code":"rateLimit","message":"Rate exceeded. [10/00:01:00] with cooldown: 00:01:00","type":"apiGateway"}`, RateLimited},
		{401, ``, Fatal},
		{502, `oops`, Retryable},
	} {
		regStatus, regResp = c.status, c.body
		res := r.Register(ctx, "x-TOKEN.com")
		if res.Outcome != c.want {
			t.Errorf("HTTP %d %s => %s (%s), want %s", c.status, c.body, res.Outcome, res.Message, c.want)
		}
		if c.want == RateLimited && res.RetryAfter != time.Minute {
			t.Errorf("cooldown should be parsed from the message, got %s", res.RetryAfter)
		}
	}

	dry := NewRegery(config.Regery{APIKey: "K", APISecret: "S"}, ct, true)
	dry.base = srv.URL
	if res := dry.Register(ctx, "example.com"); res.Outcome != DryRun {
		t.Errorf("dry run => %s", res.Outcome)
	}
	noState := ct
	noState.State = ""
	if NewRegery(config.Regery{APIKey: "k", APISecret: "s"}, noState, false).Problem() == "" {
		t.Error("missing state must be reported")
	}
	if regionCode("CA", "on") != "CA_ON" || regionCode("US", "US_NY") != "US_NY" {
		t.Error("regionCode")
	}
}

// Responses copied from https://www.namesilo.com/api-reference (2026-11-22).
func TestNameSilo(t *testing.T) {
	reply := ""
	var lastQ url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("NameSilo requires GET, got %s", r.Method)
		}
		lastQ = r.URL.Query()
		if lastQ.Get("version") != "1" || lastQ.Get("type") != "json" || lastQ.Get("key") != "K" {
			t.Errorf("standard params: %v", lastQ)
		}
		io.WriteString(w, reply)
	}))
	defer srv.Close()
	ct := config.Contact{FirstName: "John", LastName: "Smith", Email: "t@test.com", Phone: "+1.4805555555", Street: "123 N. 1st Street", City: "Anywhere", State: "AZ", PostalCode: "55555", Country: "US"}
	n := NewNameSilo(config.NameSilo{APIKey: "K", Private: true}, ct, false)
	n.base = srv.URL
	ctx := context.Background()

	reply = `{"request":{"operation":"checkRegisterAvailability","ip":"55.555.55.55"},"reply":{"code":300,"detail":"success","available":[{"domain":"namesilo.com","price":9.99,"premium":0,"duration":1},{"domain":"namesilo.org","price":19.99,"premium":0,"duration":10}],"unavailable":{"domain":"namesilo.net"},"invalid":{"domain":"n#mesilo.com"}}}`
	if a, err := n.Check(ctx, "namesilo.com"); err != nil || !a.Available || a.Premium || a.Price != "9.99 USD" {
		t.Errorf("available: %+v %v", a, err)
	}
	if a, err := n.Check(ctx, "namesilo.net"); err != nil || a.Available {
		t.Errorf("unavailable: %+v %v", a, err)
	}
	if _, err := n.Check(ctx, "n#mesilo.com"); err != ErrUnsupported {
		t.Errorf("invalid => %v", err)
	}
	reply = `{"reply":{"code":"300","detail":"success","unavailable":[{"domain":"a.com"},{"domain":"b.com"}]}}`
	if a, err := n.Check(ctx, "b.com"); err != nil || a.Available {
		t.Errorf("unavailable array: %+v %v", a, err)
	}
	// live production responses (2026-11-22)
	for _, c := range []struct {
		reply, domain string
		avail         bool
		err           error
	}{
		{`{"request":{"operation":"checkRegisterAvailability"},"reply":{"code":300,"detail":"success","available":{"domain":{"domain":"dropcatch-ns-c-81723.org","price":10.79,"renew":14.99,"premium":0,"duration":10}}}}`, "dropcatch-ns-c-81723.org", true, nil},
		{`{"reply":{"code":300,"detail":"success","unavailable":{"domain":"example.com"}}}`, "example.com", false, nil},
		{`{"reply":{"code":300,"detail":"success","available":[{"domain":"a-81723.com","price":19.99,"renew":19.99,"premium":0,"duration":10}],"unavailable":["example.com","example.net","google.com"]}}`, "example.net", false, nil},
		{`{"reply":{"code":300,"detail":"success","available":[{"domain":"a-81723.com","price":19.99,"renew":19.99,"premium":0,"duration":10}],"unavailable":["example.com","example.net","google.com"]}}`, "a-81723.com", true, nil},
		{`{"reply":{"code":300,"detail":"success","invalid":{"domain":"foobar123.lu"}}}`, "foobar123.lu", false, ErrUnsupported},
		{`{"reply":{"code":300,"detail":"success","invalid":["foobar123.lu","foobar123.tw","bankbazaar.tw"]}}`, "foobar123.tw", false, ErrUnsupported},
	} {
		reply = c.reply
		a, err := n.Check(ctx, c.domain)
		if err != c.err || (err == nil && a.Available != c.avail) {
			t.Errorf("live shape %s: %+v %v", c.domain, a, err)
		}
	}
	reply = `{"reply":{"code":300,"detail":"success","available":{"domain":{"domain":"x.org","price":10.79,"premium":0}}}}`
	if a, _ := n.Check(ctx, "x.org"); a.Price != "10.79 USD" {
		t.Errorf("wrapped price: %q", a.Price)
	}

	reply = `{"request":{"operation":"registerDomain","ip":"55.555.55.55"},"reply":{"code":300,"detail":"success","message":"Your domain registration was successfully processed.","domain":"namesilo.com","order_amount":7.77}}`
	res := n.Register(ctx, "namesilo.com")
	if res.Outcome != Success || res.Price != "7.77 USD" {
		t.Fatalf("register: %+v", res)
	}
	if lastQ.Get("domain") != "namesilo.com" || lastQ.Get("years") != "1" || lastQ.Get("private") != "1" || lastQ.Get("fn") != "John" || lastQ.Get("ph") != "+1.4805555555" || lastQ.Get("st") != "AZ" || lastQ.Has("payment_id") {
		t.Errorf("register params: %v", lastQ)
	}
	for _, c := range []struct {
		reply string
		want  Outcome
	}{
		{`{"reply":{"code":301,"detail":"success","domain":"x.com"}}`, Success},
		{`{"reply":{"code":302,"detail":"success","domain":"x.com"}}`, Success},
		{`{"reply":{"code":262,"detail":"This domain is already active within our system and therefore cannot be processed."}}`, Unavailable},
		{`{"reply":{"code":119,"detail":"Insufficient account funds for requested transaction"}}`, Fatal},
		{`{"reply":{"code":110,"detail":"Invalid API key"}}`, Fatal},
		{`{"reply":{"code":113,"detail":"This API account cannot be accessed from your IP"}}`, Fatal},
		{`{"reply":{"code":267,"detail":"Invalid domain name, or we do not support the provided extension/TLD."}}`, Fatal},
		{`{"reply":{"code":115,"detail":"Central Registry Not Responding - try again later"}}`, Retryable},
		{`{"reply":{"code":400,"detail":"Existing API request is still processing"}}`, RateLimited},
		{`{"reply":{"code":261,"detail":"Domain processing error","message":"domain is not available"}}`, Unavailable},
	} {
		reply = c.reply
		if res := n.Register(ctx, "x.com"); res.Outcome != c.want {
			t.Errorf("%s => %s, want %s", c.reply, res.Outcome, c.want)
		}
	}

	reply = `{"request":{"operation":"getAccountBalance","ip":"55.555.55.55"},"reply":{"code":300,"detail":"success","balance":355.75}}`
	if b, err := n.Balances(ctx); err != nil || len(b) != 1 || b[0].Amount != "355.75" {
		t.Errorf("balance: %v %v", b, err)
	}

	withID := NewNameSilo(config.NameSilo{APIKey: "K", ContactID: "4444444"}, ct, false)
	withID.base = srv.URL
	reply = `{"reply":{"code":300,"detail":"success","domain":"x.com"}}`
	withID.Register(ctx, "x.com")
	if lastQ.Get("contact_id") != "4444444" || lastQ.Has("fn") {
		t.Errorf("contact_id mode: %v", lastQ)
	}
}

// Shapes from https://docs.spaceship.dev/ and live GET /available (2026-11-22).
func TestSpaceship(t *testing.T) {
	check := `{"domain":"x.com","result":"available","premiumPricing":[]}`
	regStatus, regErrCode, regBody := 202, "", ``
	opStatus := "pending"
	var regReq, contactReq map[string]any
	polls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "K" || r.Header.Get("X-API-Secret") != "S" {
			t.Errorf("auth headers missing")
		}
		w.Header().Set("spaceship-operation-id", "0123456789abcdef")
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/available"):
			io.WriteString(w, check)
		case r.Method == "PUT" && r.URL.Path == "/v1/contacts":
			json.NewDecoder(r.Body).Decode(&contactReq)
			io.WriteString(w, `{"contactId":"1ZdMXpapqp9sle5dl8BlppTJXAzf5"}`)
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/v1/domains/"):
			json.NewDecoder(r.Body).Decode(&regReq)
			if regStatus == 202 {
				w.Header().Set("spaceship-async-operationid", "op123")
				w.WriteHeader(202)
				return
			}
			w.Header().Set("spaceship-error-code", regErrCode)
			w.Header().Set("Content-Type", "application/problem+json")
			if regStatus == 429 {
				w.Header().Set("Retry-After", "12")
			}
			w.WriteHeader(regStatus)
			io.WriteString(w, regBody)
		case r.Method == "GET" && r.URL.Path == "/v1/async-operations/op123":
			polls++
			st := opStatus
			if polls < 2 {
				st = "pending"
			}
			io.WriteString(w, `{"status":"`+st+`","type":"domains_Create","details":{},"createdAt":"2026-11-22T00:00:00Z"}`)
		default:
			w.WriteHeader(404)
			io.WriteString(w, `{"detail":"not found"}`)
		}
	}))
	defer srv.Close()
	ct := config.Contact{FirstName: "John", LastName: "Doe", Email: "j@example.com", Phone: "+1.5555555555", Street: "1 Main St", City: "Toronto", State: "ON", PostalCode: "M5V 1A1", Country: "CA"}
	s := NewSpaceship(config.Spaceship{APIKey: "K", APISecret: "S", Privacy: true}, ct, false)
	s.base, s.pollEvery = srv.URL, 10*time.Millisecond
	ctx := context.Background()

	for body, want := range map[string]bool{
		`{"domain":"dropcatch-ss-probe-81723.com","result":"available","premiumPricing":[]}`: true,
		`{"domain":"example.com","result":"taken","premiumPricing":[]}`:                      false,
	} {
		check = body
		if a, err := s.Check(ctx, "x.com"); err != nil || a.Available != want {
			t.Errorf("%s => %+v %v", body, a, err)
		}
	}
	for _, body := range []string{`{"domain":"foobar123.lu","result":"tldNotSupported","premiumPricing":[]}`, `{"domain":"bad_name!.com","result":"invalidDomainName","premiumPricing":[]}`} {
		check = body
		if _, err := s.Check(ctx, "x.lu"); err != ErrUnsupported {
			t.Errorf("%s => %v", body, err)
		}
	}
	check = `{"domain":"rare.io","result":"available","premiumPricing":[{"operation":"register","price":2500,"currency":"USD"}]}`
	if a, _ := s.Check(ctx, "rare.io"); !a.Premium || !a.Available {
		t.Errorf("premium: %+v", a)
	}

	opStatus = "success"
	res := s.Register(ctx, "x.com")
	if res.Outcome != Success || res.Ref != "op123" {
		t.Fatalf("register: %+v", res)
	}
	if contactReq["firstName"] != "John" || contactReq["country"] != "CA" || contactReq["stateProvince"] != "ON" || contactReq["phone"] != "+1.5555555555" {
		t.Errorf("contact body: %v", contactReq)
	}
	c := regReq["contacts"].(map[string]any)
	pp := regReq["privacyProtection"].(map[string]any)
	if regReq["years"] != float64(1) || regReq["autoRenew"] != false || pp["level"] != "high" || pp["userConsent"] != true || c["registrant"] != "1ZdMXpapqp9sle5dl8BlppTJXAzf5" || c["billing"] != c["registrant"] {
		t.Errorf("register body: %v", regReq)
	}
	polls, opStatus = 0, "failed"
	if res := s.Register(ctx, "x.com"); res.Outcome == Success || res.Outcome == Pending {
		t.Errorf("failed operation => %s", res.Outcome)
	}
	for _, c := range []struct {
		status     int
		code, body string
		want       Outcome
	}{
		{429, "application.rateLimit", `{"detail":"Too many requests"}`, RateLimited},
		{401, "application.unauthorized", `{"detail":"Unauthorized"}`, Fatal},
		{403, "application.forbidden", `{"detail":"Not allowed with the current scopes"}`, Fatal},
		{422, "business.domain.notAvailable", `{"detail":"Domain is not available"}`, Unavailable},
		{422, "business.validation", `{"detail":"Validation failed","data":[{"field":"contacts.registrant","details":"invalid"}]}`, Fatal},
		{500, "infrastructure.unexpected", `{"detail":"Unexpected error"}`, Retryable},
	} {
		regStatus, regErrCode, regBody = c.status, c.code, c.body
		if res := s.Register(ctx, "x.com"); res.Outcome != c.want {
			t.Errorf("HTTP %d %s => %s (%s), want %s", c.status, c.code, res.Outcome, res.Message, c.want)
		}
	}
	if ok, err := s.ContactExists(ctx, "missing"); ok || err != nil {
		t.Errorf("missing contact: %v %v", ok, err)
	}
}

func TestInternetBSTWCompanyNumber(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got = r.PostForm
		io.WriteString(w, `{"transactid":"x","status":"FAILURE","message":"Domain not available","code":"100002"}`)
	}))
	defer srv.Close()
	b := NewInternetBS(config.InternetBS{APIKey: "k", Password: "p", TWCompanyNumber: "00000000"}, config.Contact{FirstName: "A", Country: "CA"}, false)
	b.base = srv.URL
	b.Register(context.Background(), "sina.com.tw")
	if got.Get("registrant_x-tw-company-number") != "00000000" {
		t.Fatalf(".tw must send the company number: %v", got)
	}
	b.Register(context.Background(), "example.com")
	if got.Has("registrant_x-tw-company-number") {
		t.Fatal("only .tw gets the company number")
	}
}

// live lem.lu probe (2026-11-29): .lu rejects an organization on the tech contact
func TestInternetBSLUTechContactWithoutOrganization(t *testing.T) {
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got = r.PostForm
		io.WriteString(w, `{"transactid":"x","status":"FAILURE","message":"Domain \"lem.lu\" is not available for registration","code":"100017"}`)
	}))
	defer srv.Close()
	b := NewInternetBS(config.InternetBS{APIKey: "k", Password: "p"}, config.Contact{FirstName: "A", Organization: "Org", Country: "CA"}, false)
	b.base = srv.URL
	if res := b.Register(context.Background(), "lem.lu"); res.Outcome != Unavailable {
		t.Fatalf("100017 => %s", res.Outcome)
	}
	if got.Has("Technical_Organization") || got.Get("Registrant_Organization") != "Org" {
		t.Fatalf(".lu: no organization on the technical contact only: %v", got)
	}
	b.Register(context.Background(), "example.com")
	if got.Get("Technical_Organization") != "Org" {
		t.Fatal("other suffixes keep the organization")
	}
}

func TestDynadotUnsupportedIsFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		io.WriteString(w, `{"code":400,"message":"Bad Request","error":{"description":"Unsupported domain type: {parameter}"}}`)
	}))
	defer srv.Close()
	d := NewDynadot(config.Dynadot{APIKey: "K", APISecret: "S", ContactID: "1", Currency: "USD"}, config.Contact{}, false)
	d.base = srv.URL
	if res := d.Register(context.Background(), "lem.lu"); res.Outcome != Fatal {
		t.Fatalf("unsupported suffix must stop the registrar, got %s", res.Outcome)
	}
}

func TestNetimRegisterSendsNameservers(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/session/":
			w.Write([]byte(`{"access_token":"T"}`))
		case r.Method == "POST" && r.URL.Path == "/domain/example.lu/":
			json.NewDecoder(r.Body).Decode(&got)
			if got["ns1"] == nil || got["ns2"] == nil {
				w.WriteHeader(400)
				w.Write([]byte(`{"message":"Missing nameservers: at least 2 nameservers are required"}`))
				return
			}
			w.Write([]byte(`{"ID_OPE":12,"STATUS":"Pending","MESSAGE":""}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	// no NETIM_NAMESERVERS: Netim's nameservers are sent
	n := NewNetim(config.Netim{ID: "ID", Password: "PW", OwnerID: "OW1", AdminID: "ID", TechID: "ID", BillID: "ID"}, false)
	n.base = srv.URL
	if r := n.Register(context.Background(), "example.lu"); r.Outcome != Pending {
		t.Fatalf("default NS: %+v", r)
	}
	if got["ns1"] != "ns1.netim.net" || got["ns2"] != "ns2.netim.net" || got["ns3"] != "ns3.netim.net" || got["ns4"] != nil {
		t.Fatalf("default NS body: %v", got)
	}
	// configured nameservers win, capped at five
	n = NewNetim(config.Netim{ID: "ID", Password: "PW", OwnerID: "OW1", Nameservers: []string{"a.ns", "b.ns", "c.ns", "d.ns", "e.ns", "f.ns"}}, false)
	n.base = srv.URL
	n.Register(context.Background(), "example.lu")
	if got["ns1"] != "a.ns" || got["ns5"] != "e.ns" || got["ns6"] != nil {
		t.Fatalf("configured NS body: %v", got)
	}
	// a single configured nameserver is flagged before any order is placed
	if p := NewNetim(config.Netim{ID: "ID", Password: "PW", OwnerID: "OW1", Nameservers: []string{"a.ns"}}, false).Problem(); p == "" {
		t.Fatal("one nameserver should be a configuration problem")
	}
}

func TestNetimNameserverErrorIsFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/session/" {
			w.Write([]byte(`{"access_token":"T"}`))
			return
		}
		w.WriteHeader(400)
		w.Write([]byte(`{"message":"The minimal number of nameservers is 2"}`))
	}))
	defer srv.Close()
	n := NewNetim(config.Netim{ID: "ID", Password: "PW", OwnerID: "OW1", Nameservers: []string{"a.ns", "b.ns"}}, false)
	n.base = srv.URL
	if r := n.Register(context.Background(), "example.lu"); r.Outcome != Fatal {
		t.Fatalf("nameserver error should not be retried: %+v", r)
	}
}
