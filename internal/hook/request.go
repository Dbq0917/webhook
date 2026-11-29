package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"unicode"

	"github.com/clbanning/mxj/v2"
)

// Request represents a webhook request.
type Request struct {
	// The request ID set by the RequestID middleware.
	ID string

	// The Content-Type of the request.
	ContentType string

	// The raw request body.
	Body []byte

	// Headers is a map of the parsed headers.
	Headers map[string]interface{}

	// Query is a map of the parsed URL query values.
	Query map[string]interface{}

	// Payload is a map of the parsed payload.
	Payload map[string]interface{}

	// The underlying HTTP request.
	RawRequest *http.Request

	// Treat signature errors as simple validate failures.
	AllowSignatureErrors bool
}

func (r *Request) ParseJSONPayload() error {
	decoder := json.NewDecoder(bytes.NewReader(r.Body))
	decoder.UseNumber()

	var firstChar byte
	for i := 0; i < len(r.Body); i++ {
		if unicode.IsSpace(rune(r.Body[i])) {
			continue
		}
		firstChar = r.Body[i]
		break
	}

	if firstChar == byte('[') {
		var arrayPayload interface{}
		err := decoder.Decode(&arrayPayload)
		if err != nil {
			return fmt.Errorf("error parsing JSON array payload %+v", err)
		}

		r.Payload = make(map[string]interface{}, 1)
		r.Payload["root"] = arrayPayload
	} else {
		err := decoder.Decode(&r.Payload)
		if err != nil {
			return fmt.Errorf("error parsing JSON payload %+v", err)
		}
	}

	return nil
}

func (r *Request) ParseHeaders(headers map[string][]string) {
	r.Headers = valuesToMap(headers)
}

func (r *Request) ParseQuery(query map[string][]string) {
	r.Query = valuesToMap(query)
}

func (r *Request) ParseFormPayload() error {
	fd, err := url.ParseQuery(string(r.Body))
	if err != nil {
		return fmt.Errorf("error parsing form payload %+v", err)
	}

	r.Payload = valuesToMap(fd)

	return nil
}

// valuesToMap converts map[string][]string values into the map used by the
// request representation. A key with a single value is stored as a string so
// existing hooks keep receiving the same value they always have, while a key
// with repeated values is stored as a slice preserving every value.
func valuesToMap(values map[string][]string) map[string]interface{} {
	result := make(map[string]interface{}, len(values))

	for key, value := range values {
		if len(value) == 0 {
			continue
		}

		if len(value) == 1 {
			result[key] = value[0]
			continue
		}

		multi := make([]interface{}, len(value))
		for i, v := range value {
			multi[i] = v
		}

		result[key] = multi
	}

	return result
}

// ValuesToMap exposes the repeated-value aware conversion used by the request
// parsers so other parsers (for example multipart forms) store values the
// same way.
func ValuesToMap(values map[string][]string) map[string]interface{} {
	return valuesToMap(values)
}

func (r *Request) ParseXMLPayload() error {
	var err error

	r.Payload, err = mxj.NewMapXmlReader(bytes.NewReader(r.Body))
	if err != nil {
		return fmt.Errorf("error parsing XML payload: %+v", err)
	}

	return nil
}
