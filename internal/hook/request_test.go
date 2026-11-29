package hook

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"reflect"
	"testing"
)

func TestParseHeaders(t *testing.T) {
	r := &Request{}
	r.ParseHeaders(map[string][]string{
		"X-Single": {"only"},
		"X-Tag":    {"a", "b"},
	})

	if got := r.Headers["X-Single"]; got != "only" {
		t.Errorf("single header should remain a string, got %#v", got)
	}

	want := []interface{}{"a", "b"}
	if got := r.Headers["X-Tag"]; !reflect.DeepEqual(got, want) {
		t.Errorf("repeated header should preserve every value, want %#v got %#v", want, got)
	}
}

func TestParseQuery(t *testing.T) {
	r := &Request{}
	r.ParseQuery(map[string][]string{
		"single": {"q1"},
		"tag":    {"a", "b"},
	})

	if got := r.Query["single"]; got != "q1" {
		t.Errorf("single query value should remain a string, got %#v", got)
	}

	want := []interface{}{"a", "b"}
	if got := r.Query["tag"]; !reflect.DeepEqual(got, want) {
		t.Errorf("repeated query value should preserve every value, want %#v got %#v", want, got)
	}
}

func TestParseFormPayload(t *testing.T) {
	r := &Request{Body: []byte("single=f1&tag=a&tag=b")}

	if err := r.ParseFormPayload(); err != nil {
		t.Fatalf("ParseFormPayload returned error: %s", err)
	}

	if got := r.Payload["single"]; got != "f1" {
		t.Errorf("single form value should remain a string, got %#v", got)
	}

	want := []interface{}{"a", "b"}
	if got := r.Payload["tag"]; !reflect.DeepEqual(got, want) {
		t.Errorf("repeated form value should preserve every value, want %#v got %#v", want, got)
	}

	// Existing single-value hooks keep receiving the plain first string.
	arg := &Argument{Source: SourcePayload, Name: "tag"}
	if got, err := arg.Get(r); err != nil || got != `["a","b"]` {
		t.Errorf("Get on a repeated field renders JSON, got %q (%v)", got, err)
	}

	values, err := arg.GetAll(r)
	if err != nil || !reflect.DeepEqual(values, []string{"a", "b"}) {
		t.Errorf("GetAll should return every form value, got %#v (%v)", values, err)
	}
}

func TestArgumentGetAll(t *testing.T) {
	r := &Request{
		Headers: map[string]interface{}{
			"X-Tag":    []interface{}{"a", "b"},
			"X-Single": "only",
		},
		Query: map[string]interface{}{
			"tag":    []interface{}{"a", "b"},
			"single": "q1",
		},
	}

	for _, tt := range []struct {
		name string
		arg  *Argument
		want []string
	}{
		{"repeated header", &Argument{Source: SourceHeader, Name: "x-tag"}, []string{"a", "b"}},
		{"single header", &Argument{Source: SourceHeader, Name: "x-single"}, []string{"only"}},
		{"repeated query", &Argument{Source: SourceQuery, Name: "tag"}, []string{"a", "b"}},
		{"single query", &Argument{Source: SourceQueryAlias, Name: "single"}, []string{"q1"}},
	} {
		got, err := tt.arg.GetAll(r)
		if err != nil {
			t.Errorf("%s: unexpected error %s", tt.name, err)
		}

		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s: want %#v got %#v", tt.name, tt.want, got)
		}

		// Single values must still resolve through the legacy Get path.
		if len(tt.want) == 1 {
			legacy, err := tt.arg.Get(r)
			if err != nil || legacy != tt.want[0] {
				t.Errorf("%s: legacy Get broke, got %q (%v)", tt.name, legacy, err)
			}
		}
	}
}

func TestPayloadSignatureWithRepeatedHeader(t *testing.T) {
	body := []byte("{}")

	mac := hmac.New(sha1.New, []byte("mysecret"))
	mac.Write(body)
	valid := hex.EncodeToString(mac.Sum(nil))

	r := &Request{
		Body: body,
		Headers: map[string]interface{}{
			"X-Hub-Signature": []interface{}{"bad-signature", valid},
		},
	}

	rule := MatchRule{
		Type:   MatchHMACSHA1,
		Secret: "mysecret",
		Parameter: Argument{
			Source: SourceHeader,
			Name:   "X-Hub-Signature",
		},
	}

	ok, err := rule.Evaluate(r)
	if err != nil || !ok {
		t.Fatalf("signature rule should pass when one of the repeated headers is valid, ok=%v err=%v", ok, err)
	}

	r.Headers["X-Hub-Signature"] = []interface{}{"bad-signature", "also-bad"}

	ok, err = rule.Evaluate(r)
	if err == nil || ok {
		t.Fatalf("signature rule should fail when none of the repeated headers match, ok=%v err=%v", ok, err)
	}
}

func TestCheckScalrSignatureWithRepeatedHeaders(t *testing.T) {
	body := []byte("payload")
	date := "Fri 08 Sep 2017 11:24:32 UTC"

	mac := hmac.New(sha1.New, []byte("key"))
	mac.Write(body)
	mac.Write([]byte(date))
	valid := hex.EncodeToString(mac.Sum(nil))

	r := &Request{
		Body: body,
		Headers: map[string]interface{}{
			"X-Signature": []interface{}{valid, "stale"},
			"Date":        date,
		},
	}

	ok, err := CheckScalrSignature(r, "key", false)
	if err != nil || !ok {
		t.Fatalf("scalr signature with repeated header should use the first value without panicking, ok=%v err=%v", ok, err)
	}
}
