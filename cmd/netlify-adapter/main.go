package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/axensystem/isitdown/api"
)

type requestInput struct {
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Query      map[string]string `json:"query"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	RemoteAddr string            `json:"remoteAddr"`
}

type responseOutput struct {
	StatusCode int               `json:"statusCode"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
}

type captureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *captureWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *captureWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *captureWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.body.Write(p)
}

func buildRequest(ctx context.Context, in requestInput) (*http.Request, error) {
	if in.Path == "" {
		in.Path = "/"
	}
	target := "http://isitdown.local" + in.Path
	if len(in.Query) > 0 {
		values := url.Values{}
		for key, value := range in.Query {
			values.Set(key, value)
		}
		target += "?" + values.Encode()
	}

	req, err := http.NewRequestWithContext(ctx, in.Method, target, strings.NewReader(in.Body))
	if err != nil {
		return nil, err
	}
	for key, value := range in.Headers {
		req.Header.Set(key, value)
	}
	if in.RemoteAddr != "" {
		req.RemoteAddr = in.RemoteAddr
	} else {
		req.RemoteAddr = "127.0.0.1:0"
	}
	return req, nil
}

func writeOutput(out responseOutput) {
	_ = json.NewEncoder(os.Stdout).Encode(out)
}

func main() {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 128*1024+1))
	if err != nil || len(raw) > 128*1024 {
		writeOutput(responseOutput{
			StatusCode: http.StatusBadRequest,
			Headers:    map[string]string{"Content-Type": "application/json; charset=utf-8"},
			Body:       `{"error":{"code":"INVALID_REQUEST","message":"The function request is too large."}}`,
		})
		return
	}

	var in requestInput
	if err := json.Unmarshal(raw, &in); err != nil {
		writeOutput(responseOutput{
			StatusCode: http.StatusBadRequest,
			Headers:    map[string]string{"Content-Type": "application/json; charset=utf-8"},
			Body:       `{"error":{"code":"INVALID_REQUEST","message":"The function request is invalid."}}`,
		})
		return
	}

	req, err := buildRequest(context.Background(), in)
	if err != nil {
		writeOutput(responseOutput{
			StatusCode: http.StatusBadRequest,
			Headers:    map[string]string{"Content-Type": "application/json; charset=utf-8"},
			Body:       `{"error":{"code":"INVALID_REQUEST","message":"The function request is invalid."}}`,
		})
		return
	}

	recorder := &captureWriter{}
	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				recorder = &captureWriter{}
				recorder.Header().Set("Content-Type", "application/json; charset=utf-8")
				recorder.WriteHeader(http.StatusInternalServerError)
				_, _ = fmt.Fprintf(recorder, `{"error":{"code":"INTERNAL","message":"%s"}}`, "The diagnostic engine failed.")
			}
		}()
		api.NewHandler().ServeHTTP(recorder, req)
	}()

	headers := map[string]string{}
	for key, values := range recorder.Header() {
		if len(values) > 0 {
			headers[key] = values[0]
		}
	}
	status := recorder.status
	if status == 0 {
		status = http.StatusOK
	}
	if _, ok := headers["Content-Type"]; !ok {
		headers["Content-Type"] = "application/json; charset=utf-8"
	}

	writeOutput(responseOutput{
		StatusCode: status,
		Headers:    headers,
		Body:       recorder.body.String(),
	})
}
