package apiapp

import (
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// A tool that waits for a sentinel outlasts the server's write timeout,
// which would otherwise cut its answer off.
func TestAWaitingToolOutlastsTheWriteTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		WriteTimeout: 50 * time.Millisecond,
		Handler: waits(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(200 * time.Millisecond)
			io.WriteString(w, "joined")
		})),
	}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	resp, err := http.Get("http://" + ln.Addr().String() + "/mcp")
	if err != nil {
		t.Fatalf("the answer was cut off: %v", err)
	}
	defer resp.Body.Close()
	if body, _ := io.ReadAll(resp.Body); string(body) != "joined" {
		t.Errorf("answer = %q", body)
	}
}
