package webui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHandlerServesRootAndSPARoutesWithoutRedirect(t *testing.T) {
	handler := Handler()
	for _, target := range []string{"/", "/settings/profile"} {
		t.Run(target, func(t *testing.T) {
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, target, nil))
			if recorder.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want %d", target, recorder.Code, http.StatusOK)
			}
			if location := recorder.Header().Get("Location"); location != "" {
				t.Fatalf("GET %s redirected to %q", target, location)
			}
			if !strings.Contains(recorder.Header().Get("Content-Type"), "text/html") {
				t.Fatalf("GET %s Content-Type = %q, want HTML", target, recorder.Header().Get("Content-Type"))
			}
			if !strings.Contains(recorder.Body.String(), "<html") {
				t.Fatalf("GET %s did not serve the embedded HTML entry point", target)
			}
		})
	}
}

func TestHandlerServesEmbeddedJavaScriptAsset(t *testing.T) {
	recorder := httptest.NewRecorder()
	Handler().ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/flutter.js", nil))
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /flutter.js status = %d, want %d", recorder.Code, http.StatusOK)
	}
	if got := recorder.Header().Get("Content-Type"); !strings.Contains(got, "javascript") {
		t.Fatalf("GET /flutter.js Content-Type = %q, want JavaScript", got)
	}
	if recorder.Body.Len() == 0 {
		t.Fatal("GET /flutter.js returned an empty asset")
	}
}
