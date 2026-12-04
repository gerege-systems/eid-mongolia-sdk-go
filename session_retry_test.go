package eid

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// CA HA (хоёр instance): long-poll тасрах / 5xx → WaitForResult давтана; 4xx, ctx цуцлалт, хугацаа дуусалт → алдаа.

const completeOK = `{"state":"COMPLETE","result":{"endResult":"OK"}}`

// sessionSeq — session poll бүрд дараагийн алхмыг гүйцэтгэнэ (сүүлийнх нь давтагдана); discovery-д хариулахгүй
// (тест бүр MaxWait өгнө).
func sessionSeq(t *testing.T, n *atomic.Int32, steps ...http.HandlerFunc) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1)) - 1
		steps[min(i, len(steps)-1)](w, r)
	}
}

// cutConn — хариу өгөлгүй TCP холболтыг таслана (proxy-ийн ард instance солигдох).
func cutConn(w http.ResponseWriter, _ *http.Request) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		panic("hijack unsupported")
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		panic(err)
	}
	_ = conn.Close()
}

func TestWaitForResult_RetryCutConnection(t *testing.T) {
	var n atomic.Int32
	c, _ := server(t, sessionSeq(t, &n, cutConn, jsonReply(200, completeOK)))
	r, err := c.Session.WaitForResult(context.Background(), "s1", &WaitOptions{MaxWait: 20 * time.Second, ServerPoll: time.Second})
	if err != nil || r.State != StateComplete || n.Load() != 2 {
		t.Fatal(err, r, n.Load())
	}
}

func TestWaitForResult_Retry503(t *testing.T) {
	var n atomic.Int32
	c, _ := server(t, sessionSeq(t, &n, jsonReply(503, `{"error":"unavailable"}`), jsonReply(502, ``), jsonReply(200, completeOK)))
	r, err := c.Session.WaitForResult(context.Background(), "s1", &WaitOptions{MaxWait: 20 * time.Second, ServerPoll: time.Second})
	if err != nil || r.State != StateComplete || n.Load() != 3 {
		t.Fatal(err, r, n.Load())
	}
}

func TestWaitForResult_404NotRetried(t *testing.T) {
	var n atomic.Int32
	c, _ := server(t, sessionSeq(t, &n, jsonReply(404, `{"error":"session not found"}`), jsonReply(200, completeOK)))
	_, err := c.Session.WaitForResult(context.Background(), "s1", &WaitOptions{MaxWait: 20 * time.Second, ServerPoll: time.Second})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 404 || n.Load() != 1 {
		t.Fatal(err, n.Load())
	}
	for _, st := range []int{400, 401, 403} {
		n.Store(0)
		c, _ := server(t, sessionSeq(t, &n, jsonReply(st, `{}`), jsonReply(200, completeOK)))
		if _, err := c.Session.WaitForResult(context.Background(), "s1", &WaitOptions{MaxWait: 20 * time.Second}); err == nil || n.Load() != 1 {
			t.Fatal(st, err, n.Load())
		}
	}
}

func TestWaitForResult_RetryDeadline(t *testing.T) {
	var n atomic.Int32
	c, _ := server(t, sessionSeq(t, &n, jsonReply(503, `{}`)))
	start := time.Now()
	_, err := c.Session.WaitForResult(context.Background(), "s1", &WaitOptions{MaxWait: 1500 * time.Millisecond, ServerPoll: time.Second})
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 503 {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 1500*time.Millisecond+500*time.Millisecond || n.Load() < 2 {
		t.Fatal("хугацаанаас хэтэрсэн эсвэл давтаагүй", el, n.Load())
	}
}

func TestWaitForResult_RetryCancel(t *testing.T) {
	var n atomic.Int32
	c, _ := server(t, sessionSeq(t, &n, jsonReply(503, `{}`)))
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	start := time.Now()
	_, err := c.Session.WaitForResult(ctx, "s1", &WaitOptions{MaxWait: 30 * time.Second, ServerPoll: time.Second})
	if !errors.Is(err, context.Canceled) || time.Since(start) > 2*time.Second {
		t.Fatal(err, time.Since(start))
	}
}

func TestPollBackoff(t *testing.T) {
	for n, d := range map[int]time.Duration{1: 500 * time.Millisecond, 2: time.Second, 3: 2 * time.Second, 4: 4 * time.Second,
		5: 5 * time.Second, 60: 5 * time.Second} {
		for range 50 {
			if w := pollBackoff(n); w < d/2 || w > d {
				t.Fatal(n, w)
			}
		}
	}
}
