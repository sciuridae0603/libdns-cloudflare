package cloudflare

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/libdns/libdns"
)

func TestAPIBase(t *testing.T) {
	if got := (&Provider{}).apiBase(); got != DefaultBaseURL {
		t.Fatalf("default: got %q", got)
	}
	if got := (&Provider{BaseURL: "https://proxy.example/client/v4/"}).apiBase(); got != "https://proxy.example/client/v4" {
		t.Fatalf("custom: got %q", got)
	}
}

func TestAppendRecordsUsesBaseURL(t *testing.T) {
	var calls []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls = append(calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("missing auth header on %s", r.URL)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones":
			w.Write([]byte(`{"success":true,"result":[{"id":"z1","name":"example.com"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/client/v4/zones/z1/dns_records":
			w.Write([]byte(`{"success":true,"result":{"id":"r1","type":"TXT","name":"_acme-challenge.sub.example.com","content":"\"tok\"","ttl":120}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"success":false,"errors":[{"code":1,"message":"unexpected"}]}`))
		}
	}))
	defer srv.Close()

	p := &Provider{APIToken: "tok", BaseURL: srv.URL + "/client/v4/"}
	recs, err := p.AppendRecords(context.Background(), "example.com", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge.sub", Text: "tok"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"GET /client/v4/zones?name=example.com", "POST /client/v4/zones/z1/dns_records?"}
	if !equalStrings(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
	if len(recs) != 1 || recs[0].RR().Name != "_acme-challenge.sub" {
		t.Fatalf("unexpected records %+v", recs)
	}
}
