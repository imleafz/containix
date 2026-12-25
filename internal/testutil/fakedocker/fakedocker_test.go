package fakedocker

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return data
}

func doRequest(t *testing.T, client *http.Client, method, rawURL string, body []byte, headers ...map[string]string) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, hm := range headers {
		for k, v := range hm {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	return resp
}

func readBody(t *testing.T, resp *http.Response) []byte {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return data
}

func decodeError(t *testing.T, resp *http.Response) string {
	t.Helper()
	body := readBody(t, resp)
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatalf("error body not JSON (%q): %v", body, err)
	}
	msg, _ := doc["message"].(string)
	return msg
}

func TestPingVersionInfoAndNegotiation(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := New(
		WithAPIVersion("1.47"),
		WithMinAPIVersion("1.24"),
		WithServerVersion("27.5.1"),
		WithOSType("linux"),
		WithExperimental(true),
		WithClock(func() time.Time { return now }),
		WithImages(Image{ID: "sha256:1111111111111111111111111111111111111111111111111111111111111111", RepoTags: []string{"nginx:latest"}}),
		WithNetworks(Network{Name: "bridge"}),
		WithVolumes(Volume{Name: "data"}),
		WithContainers(Container{Name: "running", Image: "nginx:latest", Running: true}),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()

	resp := doRequest(t, client, http.MethodGet, srv.URL+"/_ping", nil)
	if resp.StatusCode != 200 || string(readBody(t, resp)) != "OK" {
		t.Fatalf("ping failed: %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Docker-Experimental"); got != "true" {
		t.Fatalf("Docker-Experimental = %q", got)
	}
	if got := resp.Header.Get("OSType"); got != "linux" {
		t.Fatalf("OSType = %q", got)
	}
	if got := resp.Header.Get("Api-Version"); got != "1.47" {
		t.Fatalf("Api-Version = %q", got)
	}
	if resp.Header.Get("Builder-Version") != "2" {
		t.Fatalf("Builder-Version = %q", resp.Header.Get("Builder-Version"))
	}
	head := doRequest(t, client, http.MethodHead, srv.URL+"/_ping", nil)
	if body := readBody(t, head); head.StatusCode != 200 || len(body) != 0 {
		t.Fatalf("HEAD _ping = %d body=%q", head.StatusCode, body)
	}
	badPing := doRequest(t, client, http.MethodPost, srv.URL+"/_ping", nil)
	if badPing.StatusCode != 405 {
		t.Fatalf("POST _ping = %d", badPing.StatusCode)
	}
	readBody(t, badPing)

	// /version 与版本前缀协商。
	resp = doRequest(t, client, http.MethodGet, srv.URL+"/version", nil)
	var ver map[string]any
	if err := json.Unmarshal(readBody(t, resp), &ver); err != nil {
		t.Fatalf("version JSON: %v", err)
	}
	if ver["Version"] != "27.5.1" || ver["ApiVersion"] != "1.47" || ver["MinAPIVersion"] != "1.24" || ver["Os"] != "linux" || ver["Experimental"] != true {
		t.Fatalf("unexpected version: %v", ver)
	}
	for _, path := range []string{"/v1.47/version", "/v1.24/version", "/v1.30/version", "/v1.47/_ping"} {
		r := doRequest(t, client, http.MethodGet, srv.URL+path, nil)
		if r.StatusCode != 200 {
			t.Fatalf("%s status = %d body=%s", path, r.StatusCode, readBody(t, r))
		}
		readBody(t, r)
	}
	tooNew := doRequest(t, client, http.MethodGet, srv.URL+"/v1.48/version", nil)
	if tooNew.StatusCode != 400 || !strings.Contains(decodeError(t, tooNew), "too new") {
		t.Fatalf("too-new version not rejected with 400")
	}
	tooOld := doRequest(t, client, http.MethodGet, srv.URL+"/v1.10/version", nil)
	if tooOld.StatusCode != 400 || !strings.Contains(decodeError(t, tooOld), "too old") {
		t.Fatalf("too-old version not rejected with 400")
	}

	// /info 统计。
	resp = doRequest(t, client, http.MethodGet, srv.URL+"/info", nil)
	var info map[string]any
	if err := json.Unmarshal(readBody(t, resp), &info); err != nil {
		t.Fatalf("info JSON: %v", err)
	}
	if info["Containers"].(float64) != 1 || info["ContainersRunning"].(float64) != 1 || info["Images"].(float64) != 1 || info["OSType"] != "linux" {
		t.Fatalf("unexpected info: %v", info)
	}

	// 未知路由与错误方法返回 JSON 错误。
	unknown := doRequest(t, client, http.MethodGet, srv.URL+"/v1.47/nope", nil)
	if unknown.StatusCode != 404 || decodeError(t, unknown) != "page not found" {
		t.Fatalf("unknown route wrong")
	}
	badMethod := doRequest(t, client, http.MethodPut, srv.URL+"/v1.47/version", nil)
	if badMethod.StatusCode != 405 {
		t.Fatalf("PUT /version = %d", badMethod.StatusCode)
	}
	readBody(t, badMethod)

	// 审计记录原始路径、规范化路径、版本、头与体。
	requests := s.Requests()
	if len(requests) == 0 {
		t.Fatal("no requests audited")
	}
	foundVersioned := false
	for _, rec := range requests {
		if rec.RawPath == "/v1.47/version" && rec.Method == http.MethodGet {
			foundVersioned = true
			if rec.Path != "/version" || rec.APIVersion != "1.47" {
				t.Fatalf("audit record wrong: %+v", rec)
			}
		}
	}
	if !foundVersioned {
		t.Fatalf("versioned request missing from audit: %+v", requests)
	}
}

func TestContainerLifecycleAndAudit(t *testing.T) {
	s := New(WithAutoEvents(false))
	imgID := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	s2 := New(
		WithAutoEvents(false),
		WithImages(Image{ID: imgID, RepoTags: []string{"nginx:latest"}, Size: 123, Labels: map[string]string{"vendor": "fake"}}),
		WithContainers(Container{ID: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", Name: "stopped", Image: "nginx:latest", ImageID: imgID}),
	)
	_ = s
	srv := s2.ServeTCP(t)
	client := srv.Client()

	// create
	createBody := mustJSON(t, map[string]any{
		"Image":  "nginx:latest",
		"Cmd":    []string{"sleep", "100"},
		"Env":    []string{"A=B"},
		"Labels": map[string]string{"app": "web"},
		"HostConfig": map[string]any{
			"Binds": []string{"/data:/data"},
		},
	})
	resp := doRequest(t, client, http.MethodPost, srv.URL+"/v1.47/containers/create?name=web", createBody, map[string]string{"X-Test": "audit"})
	if resp.StatusCode != 201 {
		t.Fatalf("create status = %d body=%s", resp.StatusCode, readBody(t, resp))
	}
	var created struct {
		Id       string
		Warnings []string
	}
	if err := json.Unmarshal(readBody(t, resp), &created); err != nil || len(created.Id) != 64 {
		t.Fatalf("create response = %+v err=%v", created, err)
	}
	id := created.Id

	// 校验审计体/头/版本。
	records := s2.Requests()
	last := records[len(records)-1]
	if last.Method != http.MethodPost || last.Path != "/containers/create" || last.RawQuery != "name=web" ||
		last.APIVersion != "1.47" || last.Headers.Get("X-Test") != "audit" ||
		!strings.Contains(string(last.Body), `"Image":"nginx:latest"`) {
		t.Fatalf("create audit record wrong: %+v", last)
	}

	// 错误与冲突。
	dup := doRequest(t, client, http.MethodPost, srv.URL+"/containers/create?name=web", createBody)
	if dup.StatusCode != 409 || !strings.Contains(decodeError(t, dup), "already in use") {
		t.Fatalf("duplicate name not 409")
	}
	missingImg := doRequest(t, client, http.MethodPost, srv.URL+"/containers/create", mustJSON(t, map[string]any{"Image": "nope:1"}))
	if missingImg.StatusCode != 404 || !strings.Contains(decodeError(t, missingImg), "No such image") {
		t.Fatalf("missing image not 404")
	}
	badJSON := doRequest(t, client, http.MethodPost, srv.URL+"/containers/create", []byte("{bad"))
	if badJSON.StatusCode != 400 {
		t.Fatalf("bad JSON status = %d", badJSON.StatusCode)
	}
	readBody(t, badJSON)
	emptyImg := doRequest(t, client, http.MethodPost, srv.URL+"/containers/create", mustJSON(t, map[string]any{}))
	if emptyImg.StatusCode != 400 {
		t.Fatalf("empty image status = %d", emptyImg.StatusCode)
	}
	readBody(t, emptyImg)

	// 列表：默认仅运行中；all=1 全部；filters。
	list := doRequest(t, client, http.MethodGet, srv.URL+"/containers/json", nil)
	var summaries []map[string]any
	if err := json.Unmarshal(readBody(t, list), &summaries); err != nil || len(summaries) != 0 {
		t.Fatalf("default list = %v err=%v", summaries, err)
	}
	allList := doRequest(t, client, http.MethodGet, srv.URL+"/v1.47/containers/json?all=1", nil)
	if err := json.Unmarshal(readBody(t, allList), &summaries); err != nil || len(summaries) != 2 {
		t.Fatalf("all list = %d items err=%v", len(summaries), err)
	}
	filterURL := srv.URL + "/containers/json?all=1&filters=" + url.QueryEscape(`{"label":{"app":"web"},"name":["web"]}`)
	filtered := doRequest(t, client, http.MethodGet, filterURL, nil)
	var filteredList []map[string]any
	if err := json.Unmarshal(readBody(t, filtered), &filteredList); err != nil || len(filteredList) != 1 || filteredList[0]["Id"] != id {
		t.Fatalf("filtered list = %v err=%v", filteredList, err)
	}
	badFilters := doRequest(t, client, http.MethodGet, srv.URL+"/containers/json?filters=notjson", nil)
	if badFilters.StatusCode != 400 {
		t.Fatalf("bad filters status = %d", badFilters.StatusCode)
	}
	readBody(t, badFilters)

	// inspect：按 id、name、短 id。
	for _, ref := range []string{id, "web", id[:12]} {
		ins := doRequest(t, client, http.MethodGet, srv.URL+"/containers/"+ref+"/json", nil)
		if ins.StatusCode != 200 {
			t.Fatalf("inspect %s status = %d", ref, ins.StatusCode)
		}
		var doc map[string]any
		if err := json.Unmarshal(readBody(t, ins), &doc); err != nil {
			t.Fatalf("inspect JSON: %v", err)
		}
		if doc["Id"] != id || doc["Name"] != "/web" || doc["Image"] != imgID {
			t.Fatalf("inspect %s wrong: id=%v name=%v image=%v", ref, doc["Id"], doc["Name"], doc["Image"])
		}
		state := doc["State"].(map[string]any)
		if state["Status"] != "created" || state["Running"] != false {
			t.Fatalf("inspect state wrong: %v", state)
		}
		cfg := doc["Config"].(map[string]any)
		if cfg["Image"] != "nginx:latest" {
			t.Fatalf("inspect config image = %v", cfg["Image"])
		}
	}
	notFound := doRequest(t, client, http.MethodGet, srv.URL+"/containers/missing/json", nil)
	if notFound.StatusCode != 404 || !strings.Contains(decodeError(t, notFound), "No such container") {
		t.Fatalf("inspect missing not 404")
	}

	// start/pause/unpause/stop/kill/restart 语义。
	expectStatus := func(method, path string, want int) {
		t.Helper()
		r := doRequest(t, client, method, srv.URL+path, nil)
		body := readBody(t, r)
		if r.StatusCode != want {
			t.Fatalf("%s %s = %d (body=%s), want %d", method, path, r.StatusCode, body, want)
		}
	}
	expectStatus(http.MethodPost, "/containers/"+id+"/start", 204)
	expectStatus(http.MethodPost, "/containers/"+id+"/start", 304)
	stats := doRequest(t, client, http.MethodGet, srv.URL+"/containers/"+id+"/stats?stream=false", nil)
	var statsDoc map[string]any
	if err := json.Unmarshal(readBody(t, stats), &statsDoc); err != nil || statsDoc["name"] != "/web" || statsDoc["id"] != id {
		t.Fatalf("stats wrong: %v err=%v", statsDoc, err)
	}
	expectStatus(http.MethodPost, "/containers/"+id+"/pause", 204)
	expectStatus(http.MethodPost, "/containers/"+id+"/pause", 409)
	expectStatus(http.MethodPost, "/containers/"+id+"/unpause", 204)
	expectStatus(http.MethodPost, "/containers/"+id+"/unpause", 409)
	expectStatus(http.MethodPost, "/containers/"+id+"/restart", 204)
	expectStatus(http.MethodPost, "/containers/"+id+"/kill", 204)
	expectStatus(http.MethodPost, "/containers/"+id+"/kill", 409)
	expectStatus(http.MethodPost, "/containers/"+id+"/stop", 304)

	// rename。
	expectStatus(http.MethodPost, "/containers/"+id+"/rename?name=api", 204)
	expectStatus(http.MethodPost, "/containers/"+id+"/rename?name=stopped", 409)
	ins := doRequest(t, client, http.MethodGet, srv.URL+"/containers/"+id+"/json", nil)
	var renamed map[string]any
	_ = json.Unmarshal(readBody(t, ins), &renamed)
	if renamed["Name"] != "/api" {
		t.Fatalf("renamed Name = %v", renamed["Name"])
	}

	// 删除：运行中 409；force 成功；再查 404。
	expectStatus(http.MethodPost, "/containers/"+id+"/start", 204)
	expectStatus(http.MethodDelete, "/containers/"+id, 409)
	expectStatus(http.MethodDelete, "/containers/"+id+"?force=1", 204)
	expectStatus(http.MethodGet, "/containers/"+id+"/json", 404)

	// prune 只清理非运行容器。
	prune := doRequest(t, client, http.MethodPost, srv.URL+"/containers/prune", nil)
	var pruneDoc struct {
		ContainersDeleted []string
		SpaceReclaimed    int
	}
	if err := json.Unmarshal(readBody(t, prune), &pruneDoc); err != nil {
		t.Fatalf("prune JSON: %v", err)
	}
	if len(pruneDoc.ContainersDeleted) != 1 || pruneDoc.ContainersDeleted[0] != "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" {
		t.Fatalf("prune deleted = %v", pruneDoc.ContainersDeleted)
	}

	// 清空审计。
	s2.ResetRequests()
	if len(s2.Requests()) != 0 {
		t.Fatal("ResetRequests failed")
	}
}

func TestContainerLogsFramesTailFollowAndChunked(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := New(
		WithAutoEvents(false),
		WithClock(func() time.Time { return base }),
		WithContainers(
			Container{
				ID: "1111111111111111111111111111111111111111111111111111111111111111", Name: "logs", Running: true, Tty: false,
				Logs: []LogLine{
					{Stream: 1, Text: "line1\n", Time: base},
					{Stream: 2, Text: "err1\n", Time: base.Add(time.Second)},
					{Stream: 1, Text: "line2\n", Time: base.Add(2 * time.Second)},
				},
			},
			Container{
				ID: "2222222222222222222222222222222222222222222222222222222222222222", Name: "tty", Running: true, Tty: true,
				Logs: []LogLine{{Stream: 1, Text: "tty-line\n", Time: base}},
			},
			Container{
				ID: "3333333333333333333333333333333333333333333333333333333333333333", Name: "slow", Running: true, Tty: false,
				LogChunkDelay: 15 * time.Millisecond,
				Logs:          []LogLine{{Stream: 1, Text: "a\n"}, {Stream: 1, Text: "b\n"}, {Stream: 1, Text: "c\n"}},
			},
		),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()

	// 多路复用帧解码。
	resp := doRequest(t, client, http.MethodGet, srv.URL+"/containers/logs/logs?stdout=1&stderr=1", nil)
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/vnd.docker.multiplexed-stream" {
		t.Fatalf("logs headers wrong: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if len(resp.TransferEncoding) == 0 || resp.TransferEncoding[0] != "chunked" {
		t.Fatalf("logs transfer encoding = %v, want chunked", resp.TransferEncoding)
	}
	frames := readAllFrames(t, resp.Body)
	_ = resp.Body.Close()
	if len(frames) != 3 || frames[0].stream != 1 || frames[0].text != "line1\n" ||
		frames[1].stream != 2 || frames[1].text != "err1\n" || frames[2].stream != 1 || frames[2].text != "line2\n" {
		t.Fatalf("frames = %+v", frames)
	}

	// tail、stdout 过滤与 timestamps。
	resp = doRequest(t, client, http.MethodGet, srv.URL+"/containers/logs/logs?stdout=1&stderr=1&tail=1", nil)
	frames = readAllFrames(t, resp.Body)
	_ = resp.Body.Close()
	if len(frames) != 1 || frames[0].text != "line2\n" {
		t.Fatalf("tail frames = %+v", frames)
	}
	resp = doRequest(t, client, http.MethodGet, srv.URL+"/containers/logs/logs?stdout=1&stderr=0", nil)
	frames = readAllFrames(t, resp.Body)
	_ = resp.Body.Close()
	if len(frames) != 2 || frames[0].stream != 1 || frames[1].stream != 1 {
		t.Fatalf("stdout-only frames = %+v", frames)
	}
	resp = doRequest(t, client, http.MethodGet, srv.URL+"/containers/logs/logs?stdout=1&stderr=1&timestamps=1", nil)
	frames = readAllFrames(t, resp.Body)
	_ = resp.Body.Close()
	if len(frames) != 3 || !strings.HasPrefix(frames[0].text, "2026-01-01T00:00:00Z line1\n") ||
		!strings.HasPrefix(frames[1].text, "2026-01-01T00:00:01Z err1\n") {
		t.Fatalf("timestamped frames = %+v", frames)
	}
	badTail := doRequest(t, client, http.MethodGet, srv.URL+"/containers/logs/logs?tail=abc", nil)
	if badTail.StatusCode != 400 {
		t.Fatalf("bad tail status = %d", badTail.StatusCode)
	}
	readBody(t, badTail)
	empty := doRequest(t, client, http.MethodGet, srv.URL+"/containers/logs/missing/logs", nil)
	if empty.StatusCode != 404 {
		t.Fatalf("missing logs status = %d", empty.StatusCode)
	}
	readBody(t, empty)

	// TTY raw stream。
	resp = doRequest(t, client, http.MethodGet, srv.URL+"/containers/tty/logs?stdout=1&stderr=1", nil)
	if resp.Header.Get("Content-Type") != "application/vnd.docker.raw-stream" {
		t.Fatalf("tty content type = %q", resp.Header.Get("Content-Type"))
	}
	if body := string(readBody(t, resp)); body != "tty-line\n" {
		t.Fatalf("tty body = %q", body)
	}

	// follow 追加日志实时输出。
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/containers/logs/logs?follow=1&stdout=1&stderr=1&since=0&tail=0", nil)
	followResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("follow request: %v", err)
	}
	br := bufio.NewReader(followResp.Body)
	done := make(chan struct{})
	go func() {
		// 等头部返回后写入新日志
		time.Sleep(30 * time.Millisecond)
		_ = s.AppendLog("logs", 1, "live1\n")
		time.Sleep(15 * time.Millisecond)
		_ = s.AppendLog("logs", 2, "live2\n")
	}()
	if err := s.WaitSubscribers(context.Background(), 0); err != nil {
		t.Fatal(err)
	}
	first := readOneFrame(t, br)
	second := readOneFrame(t, br)
	if first.stream != 1 || first.text != "live1\n" || second.stream != 2 || second.text != "live2\n" {
		t.Fatalf("follow frames = %+v %+v", first, second)
	}
	cancel()
	_ = followResp.Body.Close()
	close(done)

	// 慢日志（逐行延迟）与关闭取消。
	start := time.Now()
	resp = doRequest(t, client, http.MethodGet, srv.URL+"/containers/slow/logs?stdout=1", nil)
	frames = readAllFrames(t, resp.Body)
	_ = resp.Body.Close()
	if len(frames) != 3 || time.Since(start) < 25*time.Millisecond {
		t.Fatalf("slow logs elapsed=%v frames=%d", time.Since(start), len(frames))
	}

	// 大响应分块：2000 行（每行约 64 字节）。
	bigLogs := make([]LogLine, 2000)
	for i := range bigLogs {
		bigLogs[i] = LogLine{Stream: 1, Text: fmt.Sprintf("row-%04d-%s\n", i, strings.Repeat("x", 50))}
	}
	bigServer := New(WithAutoEvents(false), WithContainers(Container{ID: strings.Repeat("b", 64), Name: "big", Running: true, Logs: bigLogs}))
	bigTCP := bigServer.ServeTCP(t)
	bigResp := doRequest(t, bigTCP.Client(), http.MethodGet, bigTCP.URL+"/containers/big/logs?stdout=1", nil)
	if len(bigResp.TransferEncoding) == 0 || bigResp.TransferEncoding[0] != "chunked" {
		t.Fatalf("big logs transfer encoding = %v", bigResp.TransferEncoding)
	}
	bigFrames := readAllFrames(t, bigResp.Body)
	_ = bigResp.Body.Close()
	if len(bigFrames) != 2000 || bigFrames[1999].text != bigLogs[1999].Text {
		t.Fatalf("big logs frames = %d last=%q", len(bigFrames), bigFrames[len(bigFrames)-1].text)
	}
}

type logFrame struct {
	stream int
	text   string
}

func decodeAllFrames(r io.Reader) ([]logFrame, error) {
	var out []logFrame
	for {
		var header [8]byte
		_, err := io.ReadFull(r, header[:])
		if err == io.EOF {
			return out, nil
		}
		if err == io.ErrUnexpectedEOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		size := binary.BigEndian.Uint32(header[4:8])
		payload := make([]byte, size)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, err
		}
		out = append(out, logFrame{stream: int(header[0]), text: string(payload)})
	}
}

func readAllFrames(t *testing.T, r io.Reader) []logFrame {
	t.Helper()
	out, err := decodeAllFrames(r)
	if err != nil {
		t.Fatalf("read frames: %v", err)
	}
	return out
}

func readOneFrame(t *testing.T, r io.Reader) logFrame {
	t.Helper()
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	size := binary.BigEndian.Uint32(header[4:8])
	payload := make([]byte, size)
	if _, err := io.ReadFull(r, payload); err != nil {
		t.Fatalf("read frame payload: %v", err)
	}
	return logFrame{stream: int(header[0]), text: string(payload)}
}

func rawUpgrade(t *testing.T, addr, method, path, body string, extraHeaders string) (net.Conn, *bufio.Reader, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial fake daemon: %v", err)
	}
	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: fake\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n", method, path)
	if body != "" {
		fmt.Fprintf(&req, "Content-Type: application/json\r\nContent-Length: %d\r\n", len(body))
	}
	if extraHeaders != "" {
		req.WriteString(extraHeaders)
	}
	req.WriteString("\r\n")
	req.WriteString(body)
	if _, err := conn.Write([]byte(req.String())); err != nil {
		_ = conn.Close()
		t.Fatalf("write upgrade request: %v", err)
	}
	br := bufio.NewReader(conn)
	var head strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			t.Fatalf("read upgrade response head: %v (so far %q)", err, head.String())
		}
		head.WriteString(line)
		if line == "\r\n" {
			break
		}
	}
	return conn, br, head.String()
}

func serverAddr(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse server URL: %v", err)
	}
	return u.Host
}

func TestExecAndAttachHijackEcho(t *testing.T) {
	s := New(
		WithAutoEvents(false),
		WithExecGreeting(""),
		WithContainers(
			Container{ID: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", Name: "execbox", Image: "nginx:latest", Running: true, Tty: false},
			Container{ID: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", Name: "ttybox", Running: true, Tty: true, Logs: []LogLine{{Stream: 1, Text: "boot\n"}}},
			Container{ID: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", Name: "stopped", Running: false},
		),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()
	addr := serverAddr(t, srv)

	// 创建 exec（停止容器 409）。
	stoppedExec := doRequest(t, client, http.MethodPost, srv.URL+"/containers/stopped/exec", mustJSON(t, map[string]any{"Cmd": []string{"sh"}}))
	if stoppedExec.StatusCode != 409 {
		t.Fatalf("exec on stopped status = %d", stoppedExec.StatusCode)
	}
	readBody(t, stoppedExec)
	execBody := mustJSON(t, map[string]any{
		"Cmd":          []string{"sh", "-c", "cat"},
		"AttachStdin":  true,
		"AttachStdout": true,
		"AttachStderr": true,
		"Tty":          false,
	})
	createExec := doRequest(t, client, http.MethodPost, srv.URL+"/containers/execbox/exec", execBody)
	if createExec.StatusCode != 201 {
		t.Fatalf("exec create status = %d body=%s", createExec.StatusCode, readBody(t, createExec))
	}
	var execCreated struct{ Id string }
	if err := json.Unmarshal(readBody(t, createExec), &execCreated); err != nil || execCreated.Id == "" {
		t.Fatalf("exec create response: %+v err=%v", execCreated, err)
	}
	execID := execCreated.Id
	inspectExec := doRequest(t, client, http.MethodGet, srv.URL+"/exec/"+execID+"/json", nil)
	var execDoc map[string]any
	if err := json.Unmarshal(readBody(t, inspectExec), &execDoc); err != nil {
		t.Fatalf("exec inspect JSON: %v", err)
	}
	pc := execDoc["ProcessConfig"].(map[string]any)
	if execDoc["ID"] != execID || execDoc["ContainerID"] != "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" ||
		pc["entrypoint"] != "sh" || execDoc["OpenStdin"] != true || execDoc["OpenStdout"] != true {
		t.Fatalf("exec inspect wrong: %v", execDoc)
	}
	resize := doRequest(t, client, http.MethodPost, srv.URL+"/exec/"+execID+"/resize?h=24&w=80", nil)
	if resize.StatusCode != 200 {
		t.Fatalf("resize status = %d", resize.StatusCode)
	}
	readBody(t, resize)
	missingExec := doRequest(t, client, http.MethodGet, srv.URL+"/exec/nope/json", nil)
	if missingExec.StatusCode != 404 {
		t.Fatalf("missing exec status = %d", missingExec.StatusCode)
	}
	readBody(t, missingExec)

	// hijack start：请求体与首块客户端数据在同一次 Write 中发送（验证 buffered bytes 保留）。
	conn, br, head := rawUpgrade(t, addr, http.MethodPost, "/v1.47/exec/"+execID+"/start", `{"Detach":false,"Tty":false}`, "")
	if !strings.HasPrefix(head, "HTTP/1.1 101 UPGRADED") {
		t.Fatalf("exec start response head = %q", head)
	}
	if !strings.Contains(head, "Content-Type: application/vnd.docker.multiplexed-stream") || !strings.Contains(strings.ToLower(head), "upgrade: tcp") {
		t.Fatalf("exec start response headers wrong: %q", head)
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	frame := readOneFrame(t, br)
	if frame.stream != 1 || frame.text != "ping" {
		t.Fatalf("exec echo frame = %+v", frame)
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatalf("write stdin 2: %v", err)
	}
	frame = readOneFrame(t, br)
	if frame.stream != 1 || frame.text != "pong" {
		t.Fatalf("exec echo frame 2 = %+v", frame)
	}
	_ = conn.Close()

	// 同一次 Write 附带 payload（服务端 bufio.Reader 已缓冲）也必须回显。
	conn2, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	startBody := `{"Detach":false,"Tty":false}`
	rawReq := fmt.Sprintf("POST /exec/%s/start HTTP/1.1\r\nHost: fake\r\nConnection: Upgrade\r\nUpgrade: tcp\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%sbuffered", execID, len(startBody), startBody)
	if _, err := conn2.Write([]byte(rawReq)); err != nil {
		t.Fatal(err)
	}
	br2 := bufio.NewReader(conn2)
	for {
		line, err := br2.ReadString('\n')
		if err != nil {
			t.Fatalf("read head: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	if frame := readOneFrame(t, br2); frame.stream != 1 || frame.text != "buffered" {
		t.Fatalf("buffered payload echo = %+v", frame)
	}
	_ = conn2.Close()

	// attach hijack：logs 先输出，然后输入回显（TTY raw 流）。
	conn3, br3, head3 := rawUpgrade(t, addr, http.MethodPost, "/containers/ttybox/attach?logs=1&stream=1&stdin=1&stdout=1&stderr=1", "", "")
	if !strings.HasPrefix(head3, "HTTP/1.1 101 UPGRADED") || !strings.Contains(head3, "application/vnd.docker.raw-stream") {
		t.Fatalf("attach head wrong: %q", head3)
	}
	buf := make([]byte, len("boot\n"))
	if _, err := io.ReadFull(br3, buf); err != nil || string(buf) != "boot\n" {
		t.Fatalf("attach logs = %q err=%v", buf, err)
	}
	if _, err := conn3.Write([]byte("typed")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len("typed"))
	if _, err := io.ReadFull(br3, echo); err != nil || string(echo) != "typed" {
		t.Fatalf("attach echo = %q err=%v", echo, err)
	}
	_ = conn3.Close()

	// 非升级请求作为普通 HTTP 响应返回 greeting（不可 hijack）。
	greetServer := New(
		WithAutoEvents(false),
		WithExecGreeting("welcome"),
		WithExecEcho(false),
		WithContainers(Container{ID: strings.Repeat("e", 64), Name: "g", Running: true, Tty: true}),
	)
	greetTCP := greetServer.ServeTCP(t)
	greetClient := greetTCP.Client()
	execCreate := doRequest(t, greetClient, http.MethodPost, greetTCP.URL+"/containers/g/exec", mustJSON(t, map[string]any{"Cmd": []string{"x"}, "Tty": true}))
	var ge struct{ Id string }
	_ = json.Unmarshal(readBody(t, execCreate), &ge)
	plainStart := doRequest(t, greetClient, http.MethodPost, greetTCP.URL+"/exec/"+ge.Id+"/start", mustJSON(t, map[string]any{"Detach": false, "Tty": true}))
	if plainStart.StatusCode != 200 || plainStart.Header.Get("Content-Type") != "application/vnd.docker.raw-stream" {
		t.Fatalf("plain exec start = %d ct=%q", plainStart.StatusCode, plainStart.Header.Get("Content-Type"))
	}
	if got := string(readBody(t, plainStart)); got != "welcome" {
		t.Fatalf("plain exec greeting = %q", got)
	}
	detach := doRequest(t, greetClient, http.MethodPost, greetTCP.URL+"/exec/"+ge.Id+"/start", mustJSON(t, map[string]any{"Detach": true}))
	if detach.StatusCode != 200 || len(readBody(t, detach)) != 0 {
		t.Fatalf("detach exec start = %d", detach.StatusCode)
	}
	// echo=false + 无 greeting 时 hijack 在写完响应头后关闭连接。
	conn4, br4, _ := rawUpgrade(t, serverAddr(t, greetTCP), http.MethodPost, "/exec/"+ge.Id+"/start", `{"Detach":false,"Tty":true}`, "")
	_ = conn4.SetReadDeadline(time.Now().Add(2 * time.Second))
	greeting := make([]byte, len("welcome"))
	if _, err := io.ReadFull(br4, greeting); err != nil || string(greeting) != "welcome" {
		t.Fatalf("echo=false greeting = %q err=%v", greeting, err)
	}
	buf4 := make([]byte, 1)
	if _, err := br4.Read(buf4); err != io.EOF {
		t.Fatalf("echo=false hijack read = %v, want EOF", err)
	}
	_ = conn4.Close()
}

func TestImagesNetworksVolumes(t *testing.T) {
	imgID := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	s := New(
		WithAutoEvents(false),
		WithImages(
			Image{ID: imgID, RepoTags: []string{"nginx:1.0"}, RepoDigests: []string{"nginx@sha256:deadbeef"}, Labels: map[string]string{"tier": "web"}, Size: 100, Tar: []byte("faketar")},
			Image{ID: "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", Labels: map[string]string{"dangling": "yes"}},
		),
		WithContainers(Container{ID: strings.Repeat("a", 64), Name: "user", Image: "nginx:1.0", ImageID: imgID, Running: true}),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()

	// 镜像列表/检查/tag/pull/export。
	list := doRequest(t, client, http.MethodGet, srv.URL+"/images/json", nil)
	var images []map[string]any
	if err := json.Unmarshal(readBody(t, list), &images); err != nil || len(images) != 2 {
		t.Fatalf("images list = %d err=%v", len(images), err)
	}
	filtered := doRequest(t, client, http.MethodGet, srv.URL+"/images/json?filters="+url.QueryEscape(`{"label":["tier=web"]}`), nil)
	images = nil
	if err := json.Unmarshal(readBody(t, filtered), &images); err != nil || len(images) != 1 || images[0]["Id"] != imgID {
		t.Fatalf("filtered images = %v err=%v", images, err)
	}
	for _, ref := range []string{"nginx:1.0", imgID, imgID[len("sha256:"):][:12]} {
		ins := doRequest(t, client, http.MethodGet, srv.URL+"/images/"+url.PathEscape(ref)+"/json", nil)
		if ins.StatusCode != 200 {
			t.Fatalf("inspect image %s status = %d", ref, ins.StatusCode)
		}
		var doc map[string]any
		if err := json.Unmarshal(readBody(t, ins), &doc); err != nil || doc["Id"] != imgID {
			t.Fatalf("inspect image %s = %v err=%v", ref, doc["Id"], err)
		}
	}
	noImg := doRequest(t, client, http.MethodGet, srv.URL+"/images/missing/json", nil)
	if noImg.StatusCode != 404 || !strings.Contains(decodeError(t, noImg), "No such image") {
		t.Fatalf("missing image inspect not 404")
	}
	tagResp := doRequest(t, client, http.MethodPost, srv.URL+"/images/"+imgID+"/tag?repo=registry.local/demo&tag=v2", nil)
	if tagResp.StatusCode != 201 {
		t.Fatalf("tag status = %d", tagResp.StatusCode)
	}
	readBody(t, tagResp)
	ins := doRequest(t, client, http.MethodGet, srv.URL+"/images/registry.local/demo:v2/json", nil)
	var tagged map[string]any
	if err := json.Unmarshal(readBody(t, ins), &tagged); err != nil || tagged["Id"] != imgID {
		t.Fatalf("tagged inspect failed: %v %v", tagged, err)
	}
	// export
	exp := doRequest(t, client, http.MethodGet, srv.URL+"/images/nginx:1.0/get", nil)
	if body := string(readBody(t, exp)); body != "faketar" || exp.Header.Get("Content-Type") != "application/x-tar" {
		t.Fatalf("export = %q ct=%q", body, exp.Header.Get("Content-Type"))
	}
	// pull 生成流式 JSON 并注册新镜像。
	pull := doRequest(t, client, http.MethodPost, srv.URL+"/images/create?fromImage=redis&tag=7", nil)
	if pull.StatusCode != 200 {
		t.Fatalf("pull status = %d", pull.StatusCode)
	}
	dec := json.NewDecoder(pull.Body)
	lines := 0
	for {
		var msg map[string]any
		if err := dec.Decode(&msg); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("decode pull stream: %v", err)
		}
		lines++
	}
	_ = pull.Body.Close()
	if lines != 3 {
		t.Fatalf("pull stream lines = %d, want 3", lines)
	}
	redis := doRequest(t, client, http.MethodGet, srv.URL+"/images/redis:7/json", nil)
	if redis.StatusCode != 200 {
		t.Fatalf("pulled image not registered: %d", redis.StatusCode)
	}
	readBody(t, redis)
	badPull := doRequest(t, client, http.MethodPost, srv.URL+"/images/create", nil)
	if badPull.StatusCode != 400 {
		t.Fatalf("bad pull status = %d", badPull.StatusCode)
	}
	readBody(t, badPull)
	// 按镜像 ID 删除被容器使用的镜像 409；按 tag 删除多 tag 之一仅 untag；force 按 ID 可删。
	conflictDelete := doRequest(t, client, http.MethodDelete, srv.URL+"/images/"+imgID, nil)
	if conflictDelete.StatusCode != 409 {
		t.Fatalf("delete used image by ID status = %d", conflictDelete.StatusCode)
	}
	readBody(t, conflictDelete)
	untagDelete := doRequest(t, client, http.MethodDelete, srv.URL+"/images/nginx:1.0", nil)
	var untagged []map[string]any
	if untagDelete.StatusCode != 200 || json.Unmarshal(readBody(t, untagDelete), &untagged) != nil ||
		len(untagged) != 1 || untagged[0]["Untagged"] != "nginx:1.0" || untagged[0]["Deleted"] != nil {
		t.Fatalf("untag response = %d %v", untagDelete.StatusCode, untagged)
	}
	okDelete := doRequest(t, client, http.MethodDelete, srv.URL+"/images/"+imgID+"?force=1", nil)
	if okDelete.StatusCode != 200 {
		t.Fatalf("delete image by ID force status = %d", okDelete.StatusCode)
	}
	var deleted []map[string]any
	if err := json.Unmarshal(readBody(t, okDelete), &deleted); err != nil || len(deleted) < 2 {
		t.Fatalf("delete image response = %v err=%v", deleted, err)
	}
	// prune 删除 dangling 镜像。
	pruneImg := doRequest(t, client, http.MethodPost, srv.URL+"/images/prune", nil)
	var imgPrune struct {
		ImagesDeleted  []map[string]any
		SpaceReclaimed int
	}
	if err := json.Unmarshal(readBody(t, pruneImg), &imgPrune); err != nil || len(imgPrune.ImagesDeleted) != 1 {
		t.Fatalf("images prune = %+v err=%v", imgPrune, err)
	}

	// 网络创建/重名/列表/连接/断开/删除/prune。
	netBody := mustJSON(t, map[string]any{"Name": "frontend", "Driver": "bridge", "Labels": map[string]string{"env": "dev"}})
	netCreate := doRequest(t, client, http.MethodPost, srv.URL+"/networks/create", netBody)
	if netCreate.StatusCode != 201 {
		t.Fatalf("network create status = %d body=%s", netCreate.StatusCode, readBody(t, netCreate))
	}
	var netCreated struct {
		Id      string
		Warning string
	}
	if err := json.Unmarshal(readBody(t, netCreate), &netCreated); err != nil || len(netCreated.Id) != 64 {
		t.Fatalf("network create = %+v err=%v", netCreated, err)
	}
	netID := netCreated.Id
	dupNet := doRequest(t, client, http.MethodPost, srv.URL+"/networks/create", netBody)
	if dupNet.StatusCode != 409 {
		t.Fatalf("duplicate network status = %d", dupNet.StatusCode)
	}
	readBody(t, dupNet)
	badNet := doRequest(t, client, http.MethodPost, srv.URL+"/networks/create", mustJSON(t, map[string]any{}))
	if badNet.StatusCode != 400 {
		t.Fatalf("empty network name status = %d", badNet.StatusCode)
	}
	readBody(t, badNet)
	netList := doRequest(t, client, http.MethodGet, srv.URL+"/networks?filters="+url.QueryEscape(`{"name":["front"]}`), nil)
	var nets []map[string]any
	if err := json.Unmarshal(readBody(t, netList), &nets); err != nil || len(nets) != 1 || nets[0]["Name"] != "frontend" {
		t.Fatalf("networks list = %v err=%v", nets, err)
	}
	netIns := doRequest(t, client, http.MethodGet, srv.URL+"/networks/"+netID, nil)
	var netDoc map[string]any
	if err := json.Unmarshal(readBody(t, netIns), &netDoc); err != nil || netDoc["Name"] != "frontend" || netDoc["Driver"] != "bridge" {
		t.Fatalf("network inspect = %v err=%v", netDoc, err)
	}
	connect := doRequest(t, client, http.MethodPost, srv.URL+"/networks/"+netID+"/connect", mustJSON(t, map[string]any{"Container": "user"}))
	if connect.StatusCode != 200 {
		t.Fatalf("network connect = %d", connect.StatusCode)
	}
	readBody(t, connect)
	netIns = doRequest(t, client, http.MethodGet, srv.URL+"/networks/"+netID, nil)
	_ = json.Unmarshal(readBody(t, netIns), &netDoc)
	containersInNet := netDoc["Containers"].(map[string]any)
	if len(containersInNet) != 1 {
		t.Fatalf("network containers = %v", containersInNet)
	}
	delNetActive := doRequest(t, client, http.MethodDelete, srv.URL+"/networks/"+netID, nil)
	if delNetActive.StatusCode != 403 || !strings.Contains(decodeError(t, delNetActive), "active endpoints") {
		t.Fatalf("delete active network not 403")
	}
	dupConnect := doRequest(t, client, http.MethodPost, srv.URL+"/networks/"+netID+"/connect", mustJSON(t, map[string]any{"Container": "user"}))
	if dupConnect.StatusCode != 409 {
		t.Fatalf("duplicate connect = %d", dupConnect.StatusCode)
	}
	readBody(t, dupConnect)
	disconnect := doRequest(t, client, http.MethodPost, srv.URL+"/networks/"+netID+"/disconnect", mustJSON(t, map[string]any{"Container": "user"}))
	if disconnect.StatusCode != 200 {
		t.Fatalf("disconnect = %d", disconnect.StatusCode)
	}
	readBody(t, disconnect)
	disconnectAgain := doRequest(t, client, http.MethodPost, srv.URL+"/networks/"+netID+"/disconnect", mustJSON(t, map[string]any{"Container": "user"}))
	if disconnectAgain.StatusCode != 404 {
		t.Fatalf("second disconnect = %d", disconnectAgain.StatusCode)
	}
	readBody(t, disconnectAgain)
	delNet := doRequest(t, client, http.MethodDelete, srv.URL+"/networks/"+netID, nil)
	if delNet.StatusCode != 204 {
		t.Fatalf("delete network = %d", delNet.StatusCode)
	}
	readBody(t, delNet)
	// 创建另一个未使用网络并 prune。
	unused := doRequest(t, client, http.MethodPost, srv.URL+"/networks/create", mustJSON(t, map[string]any{"Name": "unused"}))
	readBody(t, unused)
	netPrune := doRequest(t, client, http.MethodPost, srv.URL+"/networks/prune", nil)
	var netPruneDoc struct{ NetworksDeleted []string }
	if err := json.Unmarshal(readBody(t, netPrune), &netPruneDoc); err != nil || len(netPruneDoc.NetworksDeleted) != 1 || netPruneDoc.NetworksDeleted[0] != "unused" {
		t.Fatalf("network prune = %+v err=%v", netPruneDoc, err)
	}

	// 卷创建/幂等/检查/占用冲突/删除/prune。
	volCreate := doRequest(t, client, http.MethodPost, srv.URL+"/volumes/create", mustJSON(t, map[string]any{"Name": "data", "Labels": map[string]string{"team": "a"}}))
	if volCreate.StatusCode != 201 {
		t.Fatalf("volume create = %d", volCreate.StatusCode)
	}
	var volDoc map[string]any
	if err := json.Unmarshal(readBody(t, volCreate), &volDoc); err != nil || volDoc["Name"] != "data" || volDoc["Driver"] != "local" {
		t.Fatalf("volume create doc = %v err=%v", volDoc, err)
	}
	volAgain := doRequest(t, client, http.MethodPost, srv.URL+"/volumes/create", mustJSON(t, map[string]any{"Name": "data"}))
	if volAgain.StatusCode != 201 {
		t.Fatalf("idempotent volume create = %d", volAgain.StatusCode)
	}
	readBody(t, volAgain)
	volList := doRequest(t, client, http.MethodGet, srv.URL+"/volumes?filters="+url.QueryEscape(`{"label":["team=a"]}`), nil)
	var volListDoc struct {
		Volumes  []map[string]any
		Warnings []string
	}
	if err := json.Unmarshal(readBody(t, volList), &volListDoc); err != nil || len(volListDoc.Volumes) != 1 || volListDoc.Volumes[0]["Name"] != "data" {
		t.Fatalf("volume list = %+v err=%v", volListDoc, err)
	}
	volIns := doRequest(t, client, http.MethodGet, srv.URL+"/volumes/data", nil)
	if err := json.Unmarshal(readBody(t, volIns), &volDoc); err != nil || volDoc["Mountpoint"] != "/var/lib/docker/volumes/data/_data" {
		t.Fatalf("volume inspect = %v err=%v", volDoc, err)
	}
	volMissing := doRequest(t, client, http.MethodGet, srv.URL+"/volumes/nope", nil)
	if volMissing.StatusCode != 404 || !strings.Contains(decodeError(t, volMissing), "no such volume") {
		t.Fatalf("missing volume not 404")
	}
	// 挂载该卷的容器阻止删除。
	mountServer := New(WithAutoEvents(false), WithVolumes(Volume{Name: "used"}), WithContainers(Container{ID: strings.Repeat("9", 64), Name: "mounted", Mounts: []Mount{{Type: "volume", Name: "used"}}}))
	mountTCP := mountServer.ServeTCP(t)
	mountClient := mountTCP.Client()
	delUsed := doRequest(t, mountClient, http.MethodDelete, mountTCP.URL+"/volumes/used", nil)
	if delUsed.StatusCode != 409 || !strings.Contains(decodeError(t, delUsed), "volume is in use") {
		t.Fatalf("delete used volume not 409")
	}
	volPrune := doRequest(t, client, http.MethodPost, srv.URL+"/volumes/prune", nil)
	var volPruneDoc struct {
		VolumesDeleted []string
		SpaceReclaimed int
	}
	if err := json.Unmarshal(readBody(t, volPrune), &volPruneDoc); err != nil || len(volPruneDoc.VolumesDeleted) != 1 || volPruneDoc.VolumesDeleted[0] != "data" {
		t.Fatalf("volume prune = %+v err=%v", volPruneDoc, err)
	}
}

func TestEventsStreamFilteringDisconnectReplay(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	now := base
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	s := New(WithAutoEvents(false), WithClock(clock))
	srv := s.ServeTCP(t)
	client := srv.Client()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("events request: %v", err)
	}
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("events headers = %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if err := s.WaitSubscribers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(resp.Body)
	readEvent := func() Event {
		t.Helper()
		ch := make(chan Event, 1)
		errCh := make(chan error, 1)
		go func() {
			var ev Event
			if err := dec.Decode(&ev); err != nil {
				errCh <- err
				return
			}
			ch <- ev
		}()
		select {
		case ev := <-ch:
			return ev
		case err := <-errCh:
			t.Fatalf("decode event: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatal("timed out reading event")
		}
		return Event{}
	}
	s.Emit(Event{Type: "container", Action: "start", Actor: Actor{ID: "cid1", Attributes: map[string]string{"name": "web", "image": "nginx"}}})
	ev := readEvent()
	if ev.Type != "container" || ev.Action != "start" || ev.Actor.ID != "cid1" || ev.Actor.Attributes["name"] != "web" ||
		ev.Status != "start" || ev.ID != "cid1" || ev.Time != base.Unix() || ev.Scope != "local" {
		t.Fatalf("event fields wrong: %+v", ev)
	}
	advance(2 * time.Second)
	s.Emit(Event{Type: "image", Action: "pull", Actor: Actor{ID: "redis:7", Attributes: map[string]string{"name": "redis:7"}}})
	ev = readEvent()
	if ev.Type != "image" || ev.Action != "pull" || ev.Time != base.Add(2*time.Second).Unix() {
		t.Fatalf("second event wrong: %+v", ev)
	}

	// CloseSubscribers 断开当前流，订阅计数归零。
	s.CloseSubscribers()
	done := make(chan error, 1)
	go func() {
		_, err := io.Copy(io.Discard, resp.Body)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("events stream read error after CloseSubscribers: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("events stream not closed by CloseSubscribers")
	}
	_ = resp.Body.Close()
	deadline := time.Now().Add(time.Second)
	for s.SubscriberCount() != 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if s.SubscriberCount() != 0 {
		t.Fatalf("subscriber count after close = %d", s.SubscriberCount())
	}

	// 历史回放（since 之前）与事件过滤。
	since := url.QueryEscape(base.Add(-time.Second).Format(time.RFC3339Nano))
	filter := url.QueryEscape(`{"type":{"container":true},"event":["start"]}`)
	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events?since="+since+"&filters="+filter, nil)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("filtered events request: %v", err)
	}
	dec2 := json.NewDecoder(resp2.Body)
	var replayed Event
	if err := dec2.Decode(&replayed); err != nil {
		t.Fatalf("decode replay: %v", err)
	}
	if replayed.Action != "start" || replayed.Actor.ID != "cid1" {
		t.Fatalf("replayed event = %+v", replayed)
	}
	// 过滤器阻止 image/pull 与 container/stop 事件。
	if err := s.WaitSubscribers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	s.Emit(Event{Type: "image", Action: "pull", Actor: Actor{ID: "x"}})
	s.Emit(Event{Type: "container", Action: "stop", Actor: Actor{ID: "cid1"}})
	s.Emit(Event{Type: "container", Action: "start", Actor: Actor{ID: "cid2"}})
	deadlineRead := make(chan Event, 1)
	errRead := make(chan error, 1)
	go func() {
		var ev Event
		if err := dec2.Decode(&ev); err != nil {
			errRead <- err
			return
		}
		deadlineRead <- ev
	}()
	select {
	case ev := <-deadlineRead:
		if ev.Actor.ID != "cid2" || ev.Action != "start" {
			t.Fatalf("filter leaked event: %+v", ev)
		}
	case err := <-errRead:
		t.Fatalf("decode filtered event: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting filtered event")
	}
	cancel()
	_ = resp2.Body.Close()

	// 非法 filters/since 返回 400。
	badF := doRequest(t, client, http.MethodGet, srv.URL+"/events?filters=oops", nil)
	if badF.StatusCode != 400 {
		t.Fatalf("bad events filters status = %d", badF.StatusCode)
	}
	readBody(t, badF)
	badSince := doRequest(t, client, http.MethodGet, srv.URL+"/events?since=not-a-time", nil)
	if badSince.StatusCode != 400 {
		t.Fatalf("bad events since status = %d", badSince.StatusCode)
	}
	readBody(t, badSince)
}

func TestFaultsInjectionDelaysDropAndCustomRoutes(t *testing.T) {
	s := New(
		WithAutoEvents(false),
		WithClock(func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }),
		WithImages(Image{ID: "sha256:1111111111111111111111111111111111111111111111111111111111111111", RepoTags: []string{"nginx"}}),
	)
	srv := s.ServeTCP(t)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}

	// FailNext n 次。
	s.FailNext(http.MethodGet, "/containers/json", 2, 500, "boom")
	for i := 0; i < 2; i++ {
		resp := doRequest(t, client, http.MethodGet, srv.URL+"/containers/json", nil)
		if resp.StatusCode != 500 || decodeError(t, resp) != "boom" {
			t.Fatalf("fault request %d did not fail as injected", i)
		}
	}
	okResp := doRequest(t, client, http.MethodGet, srv.URL+"/containers/json", nil)
	if okResp.StatusCode != 200 {
		t.Fatalf("third request status = %d", okResp.StatusCode)
	}
	readBody(t, okResp)

	// 自定义畸形响应/头/Content-Type。
	s.Inject(Fault{
		Method:      http.MethodGet,
		PathPrefix:  "/version",
		Status:      200,
		ContentType: "text/plain",
		Headers:     map[string]string{"X-Fault": "malformed"},
		Body:        "not-json",
	})
	malformed := doRequest(t, client, http.MethodGet, srv.URL+"/version", nil)
	if malformed.StatusCode != 200 || malformed.Header.Get("X-Fault") != "malformed" {
		t.Fatalf("malformed fault headers wrong: %d %q", malformed.StatusCode, malformed.Header.Get("X-Fault"))
	}
	if body := string(readBody(t, malformed)); body != "not-json" {
		t.Fatalf("malformed body = %q", body)
	}
	s.ClearFaults()

	// Match 谓词 + 无限次（Times<0）+ 延迟。
	s.Inject(Fault{
		Match:  func(r *http.Request) bool { return r.Header.Get("X-Trigger-Fault") == "1" },
		Status: http.StatusTeapot,
		Body:   `{"message":"teapot"}`,
		Times:  -1,
	})
	for i := 0; i < 2; i++ {
		resp := doRequest(t, client, http.MethodGet, srv.URL+"/info", nil, map[string]string{"X-Trigger-Fault": "1"})
		if resp.StatusCode != http.StatusTeapot {
			t.Fatalf("match fault status = %d", resp.StatusCode)
		}
		readBody(t, resp)
	}
	s.ClearFaults()
	infoOK := doRequest(t, client, http.MethodGet, srv.URL+"/info", nil)
	if infoOK.StatusCode != 200 {
		t.Fatalf("info after ClearFaults = %d", infoOK.StatusCode)
	}
	readBody(t, infoOK)

	start := time.Now()
	s.DelayNext(http.MethodGet, "/version", 1, 120*time.Millisecond)
	delayed := doRequest(t, client, http.MethodGet, srv.URL+"/version", nil)
	if delayed.StatusCode != 200 {
		t.Fatalf("delayed version status = %d", delayed.StatusCode)
	}
	readBody(t, delayed)
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Fatalf("delay not applied: %v", elapsed)
	}

	// 延迟遇客户端超时取消：请求失败且耗尽故障规则。
	s.DelayNext(http.MethodGet, "/version", 1, 800*time.Millisecond)
	shortClient := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 40 * time.Millisecond}
	if _, err := shortClient.Get(srv.URL + "/version"); err == nil {
		t.Fatal("expected client timeout")
	}
	after := doRequest(t, client, http.MethodGet, srv.URL+"/version", nil)
	if after.StatusCode != 200 {
		t.Fatalf("after canceled delay status = %d", after.StatusCode)
	}
	readBody(t, after)

	// DropNext 断连：客户端得到错误。
	s.DropNext(http.MethodGet, "/version", 1)
	if _, err := client.Get(srv.URL + "/version"); err == nil {
		t.Fatal("expected connection drop error")
	}
	recovered := doRequest(t, client, http.MethodGet, srv.URL+"/version", nil)
	if recovered.StatusCode != 200 {
		t.Fatalf("after drop status = %d", recovered.StatusCode)
	}
	readBody(t, recovered)

	// 自定义路由在版本前缀规范化后执行。
	s.HandleFunc("GET /custom/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "yes")
		_, _ = io.WriteString(w, "custom:"+r.URL.Path)
	})
	custom := doRequest(t, client, http.MethodGet, srv.URL+"/v1.47/custom/status", nil)
	if body := string(readBody(t, custom)); custom.StatusCode != 200 || body != "custom:/custom/status" || custom.Header.Get("X-Custom") != "yes" {
		t.Fatalf("custom route = %d %q", custom.StatusCode, body)
	}
}

func TestServeUnixClientAndCleanup(t *testing.T) {
	s := New(
		WithAutoEvents(false),
		WithImages(Image{ID: "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd", RepoTags: []string{"alpine:latest"}}),
	)
	u := s.ServeUnix(t)
	if !strings.HasPrefix(u.URL, "unix://") || u.HTTPURL != "http://docker" {
		t.Fatalf("unix URLs wrong: %q %q", u.URL, u.HTTPURL)
	}
	info, err := os.Stat(u.Path)
	if err != nil || info.Mode()&os.ModeSocket == 0 {
		t.Fatalf("unix socket missing or not socket: %v %v", info, err)
	}
	client := u.Client()
	resp, err := client.Get(u.HTTPURL + "/_ping")
	if err != nil {
		t.Fatalf("unix ping: %v", err)
	}
	if resp.StatusCode != 200 || string(readBody(t, resp)) != "OK" {
		t.Fatalf("unix ping wrong: %d", resp.StatusCode)
	}
	createReq, _ := http.NewRequest(http.MethodPost, u.HTTPURL+"/containers/create?name=unixbox", strings.NewReader(`{"Image":"alpine:latest"}`))
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := client.Do(createReq)
	if err != nil {
		t.Fatalf("unix create: %v", err)
	}
	if createResp.StatusCode != 201 {
		t.Fatalf("unix create status = %d body=%s", createResp.StatusCode, readBody(t, createResp))
	}
	readBody(t, createResp)

	sockPath := u.Path
	u.Close()
	u.Close() // 幂等
	if _, err := os.Stat(sockPath); !os.IsNotExist(err) {
		t.Fatalf("unix socket still exists after Close: %v", err)
	}
	if _, err := os.Stat(u.dir); !os.IsNotExist(err) {
		t.Fatalf("unix temp dir still exists after Close: %v", err)
	}
}

func TestConcurrentOperationsAndCloseStopsStreams(t *testing.T) {
	s := New(
		WithAutoEvents(true),
		WithImages(Image{ID: "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", RepoTags: []string{"busybox:latest"}}),
	)
	srv := s.ServeTCP(t)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 10 * time.Second}

	const workers = 8
	var wg sync.WaitGroup
	errCh := make(chan error, workers*10)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := fmt.Sprintf("w%d", i)
			create := mustJSON(t, map[string]any{"Image": "busybox:latest", "Labels": map[string]string{"worker": name}})
			resp, err := client.Post(srv.URL+"/containers/create?name="+name, "application/json", bytes.NewReader(create))
			if err != nil {
				errCh <- err
				return
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != 201 {
				errCh <- fmt.Errorf("create %s: %d %s", name, resp.StatusCode, body)
				return
			}
			var doc struct{ Id string }
			_ = json.Unmarshal(body, &doc)
			startResp, err := client.Post(srv.URL+"/containers/"+doc.Id+"/start", "application/json", nil)
			if err != nil {
				errCh <- err
				return
			}
			_, _ = io.Copy(io.Discard, startResp.Body)
			_ = startResp.Body.Close()
			if err := s.AppendLog(doc.Id, 1, "hello "+name+"\n"); err != nil {
				errCh <- err
				return
			}
			logResp, err := client.Get(srv.URL + "/containers/" + doc.Id + "/logs?stdout=1")
			if err != nil {
				errCh <- err
				return
			}
			frames, err := decodeAllFrames(logResp.Body)
			_ = logResp.Body.Close()
			if err != nil {
				errCh <- err
				return
			}
			if len(frames) != 1 || !strings.Contains(frames[0].text, name) {
				errCh <- fmt.Errorf("logs for %s: %+v", name, frames)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("worker error: %v", err)
	}
	list := doRequest(t, client, http.MethodGet, srv.URL+"/containers/json?all=1", nil)
	var summaries []map[string]any
	if err := json.Unmarshal(readBody(t, list), &summaries); err != nil || len(summaries) != workers {
		t.Fatalf("containers after concurrency = %d err=%v", len(summaries), err)
	}
	if got := len(s.Requests()); got < workers*3 {
		t.Fatalf("audit count = %d, want >= %d", got, workers*3)
	}
	reqs := s.Requests()
	reqs[0].Method = "MUTATED"
	if s.Requests()[0].Method == "MUTATED" {
		t.Fatal("Requests did not return a copy")
	}

	// 打开事件订阅与日志 follow，然后 Close 应让其结束。
	evResp, err := client.Get(srv.URL + "/events")
	if err != nil {
		t.Fatalf("events open: %v", err)
	}
	if err := s.WaitSubscribers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	someID := ""
	for id, c := range s.containers {
		if c.Running {
			someID = id
			break
		}
	}
	s.mu.Unlock()
	if someID == "" {
		t.Fatal("no running container for follow test")
	}
	followReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/containers/"+someID+"/logs?follow=1&stdout=1&tail=0", nil)
	followResp, err := client.Do(followReq)
	if err != nil {
		t.Fatalf("follow open: %v", err)
	}

	s.Close()
	evDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, evResp.Body)
		_ = evResp.Body.Close()
		close(evDone)
	}()
	if _, err := io.Copy(io.Discard, followResp.Body); err != nil {
		t.Fatalf("read follow after close: %v", err)
	}
	_ = followResp.Body.Close()
	select {
	case <-evDone:
	case <-time.After(2 * time.Second):
		t.Fatal("events handler did not exit after Close")
	}
	deadline := time.Now().Add(time.Second)
	for {
		s.mu.Lock()
		subs := len(s.eventSubs)
		hijacked := len(s.hijacked)
		s.mu.Unlock()
		if subs == 0 && hijacked == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("state leaked after Close: subs=%d hijacked=%d", subs, hijacked)
		}
		time.Sleep(2 * time.Millisecond)
	}
	// Close 后 Emit 不 panic 且不阻塞。
	s.Emit(Event{Type: "container", Action: "start", Actor: Actor{ID: "after-close"}})
}

func TestLargeContainerListResponse(t *testing.T) {
	const n = 400
	containers := make([]Container, n)
	for i := range containers {
		containers[i] = Container{
			Name:   fmt.Sprintf("bulk-%03d", i),
			Image:  "nginx:latest",
			Labels: map[string]string{"bulk": "yes"},
		}
	}
	s := New(WithAutoEvents(false), WithContainers(containers...))
	srv := s.ServeTCP(t)
	resp := doRequest(t, srv.Client(), http.MethodGet, srv.URL+"/containers/json?all=1", nil)
	if resp.StatusCode != 200 {
		t.Fatalf("bulk list status = %d", resp.StatusCode)
	}
	body := readBody(t, resp)
	var list []map[string]any
	if err := json.Unmarshal(body, &list); err != nil || len(list) != n {
		t.Fatalf("bulk list = %d items err=%v", len(list), err)
	}
	if len(body) < 100*1024 {
		t.Fatalf("bulk response unexpectedly small: %d bytes", len(body))
	}
}

func TestImageDeleteTagIDForceAndPruneInUse(t *testing.T) {
	img1 := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	img2 := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	img3 := "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	img4 := "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	dangling := "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	danglingUsed := "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
	s := New(
		WithAutoEvents(false),
		WithImages(
			Image{ID: img1, RepoTags: []string{"nginx:1.0", "nginx:latest"}},
			Image{ID: img2, RepoTags: []string{"app:1", "app:2"}},
			Image{ID: img3, RepoTags: []string{"unused:1", "unused:2"}},
			Image{ID: img4, RepoTags: []string{"single:1"}},
			Image{ID: dangling, Labels: map[string]string{"dangling": "yes"}},
			Image{ID: danglingUsed, Labels: map[string]string{"dangling": "used"}},
		),
		WithContainers(
			Container{ID: strings.Repeat("1", 64), Name: "u1", Image: "nginx:latest", ImageID: img1},
			Container{ID: strings.Repeat("2", 64), Name: "u2", Image: "app:2", ImageID: img2},
			Container{ID: strings.Repeat("3", 64), Name: "u3", Image: "dangling", ImageID: danglingUsed},
		),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()

	type item struct {
		Untagged string `json:"Untagged"`
		Deleted  string `json:"Deleted"`
	}
	del := func(path string) (int, []item, string) {
		t.Helper()
		resp := doRequest(t, client, http.MethodDelete, srv.URL+path, nil)
		body := readBody(t, resp)
		status := resp.StatusCode
		if status != 200 {
			var doc map[string]string
			_ = json.Unmarshal(body, &doc)
			return status, nil, doc["message"]
		}
		var items []item
		if err := json.Unmarshal(body, &items); err != nil {
			t.Fatalf("decode delete response %q: %v", body, err)
		}
		return status, items, ""
	}

	// 多 tag 镜像按 tag 删除：仅移除该 tag 并只报 Untagged；镜像保留。
	status, items, _ := del("/images/nginx:1.0")
	if status != 200 || len(items) != 1 || items[0].Untagged != "nginx:1.0" || items[0].Deleted != "" {
		t.Fatalf("delete tag with other tags = %d %+v", status, items)
	}
	ins := doRequest(t, client, http.MethodGet, srv.URL+"/images/"+img1+"/json", nil)
	var doc map[string]any
	if err := json.Unmarshal(readBody(t, ins), &doc); err != nil || ins.StatusCode != 200 {
		t.Fatalf("image should remain after untag: status=%d err=%v", ins.StatusCode, err)
	}
	tags := doc["RepoTags"].([]any)
	if len(tags) != 1 || tags[0] != "nginx:latest" {
		t.Fatalf("remaining tags = %v", tags)
	}

	// 最后一个 tag 且镜像被容器使用：未 force -> 409 且不改动；force -> Untagged + Deleted。
	status, _, msg := del("/images/nginx:latest")
	if status != 409 || !strings.Contains(msg, "must be forced") {
		t.Fatalf("delete last used tag without force = %d %q", status, msg)
	}
	ins = doRequest(t, client, http.MethodGet, srv.URL+"/images/"+img1+"/json", nil)
	if ins.StatusCode != 200 {
		t.Fatalf("conflict must not remove image/tag: %d", ins.StatusCode)
	}
	readBody(t, ins)
	status, items, _ = del("/images/nginx:latest?force=1")
	if status != 200 || len(items) != 2 || items[0].Untagged != "nginx:latest" || items[1].Deleted != img1 {
		t.Fatalf("delete last used tag with force = %d %+v", status, items)
	}
	missing := doRequest(t, client, http.MethodGet, srv.URL+"/images/"+img1+"/json", nil)
	if missing.StatusCode != 404 {
		t.Fatalf("deleted image still inspectable: %d", missing.StatusCode)
	}
	readBody(t, missing)

	// force 按 tag 删除多 tag 中的非最后 tag：仍只 untag 该 tag。
	status, items, _ = del("/images/app:1?force=1")
	if status != 200 || len(items) != 1 || items[0].Untagged != "app:1" || items[0].Deleted != "" {
		t.Fatalf("force untag non-last tag = %d %+v", status, items)
	}

	// 按镜像 ID 删除：被容器使用时未 force 409；force 删除全部剩余 tag 与镜像。
	status, _, msg = del("/images/" + img2)
	if status != 409 || !strings.Contains(msg, "must be forced") {
		t.Fatalf("delete used image by ID = %d %q", status, msg)
	}
	status, items, _ = del("/images/" + img2 + "?force=1")
	if status != 200 || len(items) != 2 || items[0].Untagged != "app:2" || items[1].Deleted != img2 {
		t.Fatalf("delete used image by ID force = %d %+v", status, items)
	}

	// 按短 ID 删除多引用（2 tags）镜像：未 force 返回 409 "referenced in multiple repositories"，
	// force 才清全部 tag 并删除镜像。
	shortID := img3[len("sha256:"):][:12]
	status, _, msg = del("/images/" + shortID)
	if status != 409 || !strings.Contains(msg, "referenced in multiple repositories") {
		t.Fatalf("delete multi-ref image by short ID without force = %d %q", status, msg)
	}
	still := doRequest(t, client, http.MethodGet, srv.URL+"/images/"+img3+"/json", nil)
	if still.StatusCode != 200 {
		t.Fatalf("multi-ref image removed by rejected delete: %d", still.StatusCode)
	}
	readBody(t, still)
	status, items, _ = del("/images/" + shortID + "?force=1")
	if status != 200 || len(items) != 3 ||
		items[0].Untagged != "unused:1" || items[1].Untagged != "unused:2" || items[2].Deleted != img3 {
		t.Fatalf("delete multi-ref image by short ID force = %d %+v", status, items)
	}
	// 单引用未使用镜像按完整 ID 无 force 可删。
	status, items, _ = del("/images/" + img4)
	if status != 200 || len(items) != 2 || items[0].Untagged != "single:1" || items[1].Deleted != img4 {
		t.Fatalf("delete single-ref image by ID = %d %+v", status, items)
	}
	status, _, msg = del("/images/no-such-image")
	if status != 404 || !strings.Contains(msg, "No such image") {
		t.Fatalf("delete missing image = %d %q", status, msg)
	}

	// prune 跳过仍被容器引用的 dangling 镜像，仅清理未被引用的 dangling。
	prune := doRequest(t, client, http.MethodPost, srv.URL+"/images/prune", nil)
	var pruneDoc struct {
		ImagesDeleted []map[string]string
	}
	if err := json.Unmarshal(readBody(t, prune), &pruneDoc); err != nil || len(pruneDoc.ImagesDeleted) != 1 || pruneDoc.ImagesDeleted[0]["Deleted"] != dangling {
		t.Fatalf("prune dangling = %+v err=%v", pruneDoc, err)
	}
	kept := doRequest(t, client, http.MethodGet, srv.URL+"/images/"+danglingUsed+"/json", nil)
	if kept.StatusCode != 200 {
		t.Fatalf("referenced dangling image pruned: %d", kept.StatusCode)
	}
	readBody(t, kept)
}

func TestImageDeleteDigestReferencesAndPrune(t *testing.T) {
	mixedID := "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digestOnlyID := "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	usedDigestID := "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	danglingID := "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	const (
		mixedDigest1 = "multi@sha256:aaaa"
		mixedDigest2 = "multi@sha256:bbbb"
		onlyDigest   = "only@sha256:cccc"
		usedDigest   = "used@sha256:dddd"
	)
	s := New(
		WithAutoEvents(false),
		WithImages(
			Image{ID: mixedID, RepoTags: []string{"multi:1"}, RepoDigests: []string{mixedDigest1, mixedDigest2}},
			Image{ID: digestOnlyID, RepoDigests: []string{onlyDigest}},
			Image{ID: usedDigestID, RepoDigests: []string{usedDigest}},
			Image{ID: danglingID, Labels: map[string]string{"dangling": "yes"}},
		),
		WithContainers(Container{ID: strings.Repeat("4", 64), Name: "ud", Image: usedDigest, ImageID: usedDigestID}),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()

	type item struct {
		Untagged string `json:"Untagged"`
		Deleted  string `json:"Deleted"`
	}
	del := func(ref string, force bool) (int, []item, string) {
		t.Helper()
		path := "/images/" + url.PathEscape(ref)
		if force {
			path += "?force=1"
		}
		resp := doRequest(t, client, http.MethodDelete, srv.URL+path, nil)
		body := readBody(t, resp)
		status := resp.StatusCode
		if status != 200 {
			var doc map[string]string
			_ = json.Unmarshal(body, &doc)
			return status, nil, doc["message"]
		}
		var items []item
		if err := json.Unmarshal(body, &items); err != nil {
			t.Fatalf("decode delete %s response %q: %v", ref, body, err)
		}
		return status, items, ""
	}
	inspect := func(id string) map[string]any {
		t.Helper()
		resp := doRequest(t, client, http.MethodGet, srv.URL+"/images/"+id+"/json", nil)
		body := readBody(t, resp)
		if resp.StatusCode == 404 {
			return nil
		}
		if resp.StatusCode != 200 {
			t.Fatalf("inspect %s status = %d body=%s", id, resp.StatusCode, body)
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("decode inspect %s: %v", id, err)
		}
		return doc
	}
	imageIDs := func(query string) map[string]bool {
		t.Helper()
		resp := doRequest(t, client, http.MethodGet, srv.URL+"/images/json"+query, nil)
		body := readBody(t, resp)
		if resp.StatusCode != 200 {
			t.Fatalf("image list %s status = %d body=%s", query, resp.StatusCode, body)
		}
		var list []map[string]any
		if err := json.Unmarshal(body, &list); err != nil {
			t.Fatalf("decode image list: %v", err)
		}
		out := map[string]bool{}
		for _, img := range list {
			out[img["Id"].(string)] = true
		}
		return out
	}

	// dangling 过滤与 prune 一致：只要仍有 RepoDigests 引用就不算 dangling。
	danglingFilter := url.QueryEscape(`{"dangling":["true"]}`)
	if got := imageIDs("?filters=" + danglingFilter); len(got) != 1 || !got[danglingID] {
		t.Fatalf("dangling=true list = %v, want only dangling image", got)
	}
	if got := imageIDs("?filters=" + url.QueryEscape(`{"dangling":["false"]}`)); len(got) != 3 || got[danglingID] {
		t.Fatalf("dangling=false list = %v, want tagged/digest-referenced images", got)
	}

	// 按 ID/短 ID 删除混合 tag+digest 多引用镜像：未 force -> 409 referenced in multiple repositories。
	status, _, msg := del(mixedID[len("sha256:"):][:12], false)
	if status != 409 || !strings.Contains(msg, "referenced in multiple repositories") {
		t.Fatalf("delete multi-ref (tag+digest) image by short ID without force = %d %q", status, msg)
	}

	// DELETE digest 引用：只移除对应 RepoDigests 条目并报该 Untagged，tag 与其它 digest 保留。
	status, items, msg := del(mixedDigest1, false)
	if status != 200 || len(items) != 1 || items[0].Untagged != mixedDigest1 || items[0].Deleted != "" {
		t.Fatalf("delete digest reference = %d %+v %q", status, items, msg)
	}
	doc := inspect(mixedID)
	if doc == nil {
		t.Fatal("image removed while tags/other digests remain after digest delete")
	}
	if tags := doc["RepoTags"].([]any); len(tags) != 1 || tags[0] != "multi:1" {
		t.Fatalf("RepoTags after digest delete = %v", doc["RepoTags"])
	}
	if digests := doc["RepoDigests"].([]any); len(digests) != 1 || digests[0] != mixedDigest2 {
		t.Fatalf("RepoDigests after digest delete = %v", doc["RepoDigests"])
	}

	// 删除 tag 但仍有 RepoDigests 引用：仅移除 tag，镜像保留（不能因 RepoTags 为空删除整个镜像）。
	status, items, msg = del("multi:1", false)
	if status != 200 || len(items) != 1 || items[0].Untagged != "multi:1" || items[0].Deleted != "" {
		t.Fatalf("delete tag with remaining digest ref = %d %+v %q", status, items, msg)
	}
	doc = inspect(mixedID)
	if doc == nil {
		t.Fatal("image removed while digest reference remains after tag delete")
	}
	if tags := doc["RepoTags"].([]any); len(tags) != 0 {
		t.Fatalf("RepoTags after last tag delete = %v", doc["RepoTags"])
	}
	if digests := doc["RepoDigests"].([]any); len(digests) != 1 || digests[0] != mixedDigest2 {
		t.Fatalf("RepoDigests after last tag delete = %v", doc["RepoDigests"])
	}

	// 删除最后一个 digest 引用：返回 Untagged digest + Deleted 并移除镜像。
	status, items, msg = del(mixedDigest2, false)
	if status != 200 || len(items) != 2 || items[0].Untagged != mixedDigest2 || items[1].Deleted != mixedID {
		t.Fatalf("delete last digest reference = %d %+v %q", status, items, msg)
	}
	if doc := inspect(mixedID); doc != nil {
		t.Fatalf("image still present after last digest reference deleted: %v", doc["Id"])
	}

	// prune：有 digest 引用（无 tag）的镜像不是 dangling，仅清理真正无引用的 dangling 镜像。
	prune := doRequest(t, client, http.MethodPost, srv.URL+"/images/prune", nil)
	var pruneDoc struct {
		ImagesDeleted []map[string]string
	}
	if err := json.Unmarshal(readBody(t, prune), &pruneDoc); err != nil ||
		len(pruneDoc.ImagesDeleted) != 1 || pruneDoc.ImagesDeleted[0]["Deleted"] != danglingID {
		t.Fatalf("prune with digest-referenced images = %+v err=%v", pruneDoc, err)
	}
	if inspect(digestOnlyID) == nil || inspect(usedDigestID) == nil {
		t.Fatal("prune removed image still referenced by RepoDigests")
	}

	// digest 最后一个引用且镜像被容器占用：未 force -> 409；force -> Untagged + Deleted。
	status, _, msg = del(usedDigest, false)
	if status != 409 || !strings.Contains(msg, "being used by container") {
		t.Fatalf("delete last used digest without force = %d %q", status, msg)
	}
	status, items, msg = del(usedDigest, true)
	if status != 200 || len(items) != 2 || items[0].Untagged != usedDigest || items[1].Deleted != usedDigestID {
		t.Fatalf("delete last used digest with force = %d %+v %q", status, items, msg)
	}

	// digest-only 镜像的最后一个引用删除 -> Untagged + Deleted。
	status, items, msg = del(onlyDigest, false)
	if status != 200 || len(items) != 2 || items[0].Untagged != onlyDigest || items[1].Deleted != digestOnlyID {
		t.Fatalf("delete only digest reference = %d %+v %q", status, items, msg)
	}
	if inspect(digestOnlyID) != nil {
		t.Fatal("digest-only image still present after deleting its last digest")
	}

	// 不存在的 digest 引用 404。
	status, _, msg = del("missing@sha256:deadbeef", false)
	if status != 404 || !strings.Contains(msg, "No such image") {
		t.Fatalf("delete missing digest = %d %q", status, msg)
	}
}

func TestContainerCreateMountsPreventVolumeDelete(t *testing.T) {
	s := New(
		WithAutoEvents(false),
		WithImages(Image{RepoTags: []string{"nginx:latest"}}),
		WithVolumes(Volume{Name: "data"}, Volume{Name: "data2"}),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()
	createBody := mustJSON(t, map[string]any{
		"Image": "nginx:latest",
		"HostConfig": map[string]any{
			"Binds": []string{"data:/data"},
			"Mounts": []any{
				map[string]any{"Type": "volume", "Source": "data2", "Target": "/mnt/data2"},
			},
		},
	})
	resp := doRequest(t, client, http.MethodPost, srv.URL+"/containers/create?name=mounted", createBody)
	if resp.StatusCode != 201 {
		t.Fatalf("create mounted container = %d body=%s", resp.StatusCode, readBody(t, resp))
	}
	readBody(t, resp)
	ins := doRequest(t, client, http.MethodGet, srv.URL+"/containers/mounted/json", nil)
	var doc map[string]any
	if err := json.Unmarshal(readBody(t, ins), &doc); err != nil {
		t.Fatalf("inspect JSON: %v", err)
	}
	mounts, _ := doc["Mounts"].([]any)
	if len(mounts) != 2 {
		t.Fatalf("inspect mounts = %v", doc["Mounts"])
	}
	for _, vol := range []string{"data", "data2"} {
		del := doRequest(t, client, http.MethodDelete, srv.URL+"/volumes/"+vol, nil)
		if del.StatusCode != 409 || !strings.Contains(decodeError(t, del), "volume is in use") {
			t.Fatalf("delete volume %s in use = %d", vol, del.StatusCode)
		}
	}
	delContainer := doRequest(t, client, http.MethodDelete, srv.URL+"/containers/mounted", nil)
	if delContainer.StatusCode != 204 {
		t.Fatalf("delete mounted container = %d", delContainer.StatusCode)
	}
	readBody(t, delContainer)
	for _, vol := range []string{"data", "data2"} {
		del := doRequest(t, client, http.MethodDelete, srv.URL+"/volumes/"+vol, nil)
		if del.StatusCode != 204 {
			t.Fatalf("delete volume %s after container removal = %d", vol, del.StatusCode)
		}
		readBody(t, del)
	}
}

func TestEventsUntilUsesInjectedClockAndLogWaitersCleanup(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	s := New(
		WithAutoEvents(false),
		WithClock(clock),
		WithContainers(
			Container{ID: strings.Repeat("a", 64), Name: "events-clock", Running: true},
			Container{ID: strings.Repeat("b", 64), Name: "waiter-delete", Running: true},
			Container{ID: strings.Repeat("c", 64), Name: "waiter-close", Running: true},
		),
	)
	srv := s.ServeTCP(t)
	client := srv.Client()

	// /events?until 使用注入时钟：推进 fake clock 后立即结束流。
	until := now.Add(2 * time.Second).Format(time.RFC3339Nano)
	evReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/events?until="+url.QueryEscape(until), nil)
	evResp, err := client.Do(evReq)
	if err != nil {
		t.Fatalf("open events until: %v", err)
	}
	if err := s.WaitSubscribers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, evResp.Body)
		_ = evResp.Body.Close()
		close(done)
	}()
	advance(3 * time.Second)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("events stream with until did not close after fake clock advanced")
	}

	// 日志 follow 后删除容器：logWaiters 条目被移除且 handler 结束。
	followCtx, cancelFollow := context.WithCancel(context.Background())
	defer cancelFollow()
	followReq, _ := http.NewRequestWithContext(followCtx, http.MethodGet, srv.URL+"/containers/waiter-delete/logs?follow=1&stdout=1&tail=0", nil)
	followResp, err := client.Do(followReq)
	if err != nil {
		t.Fatalf("follow logs: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		_, ok := s.logWaiters[strings.Repeat("b", 64)]
		s.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("follow handler did not register log waiter")
		}
		time.Sleep(2 * time.Millisecond)
	}
	del := doRequest(t, client, http.MethodDelete, srv.URL+"/containers/waiter-delete?force=1", nil)
	if del.StatusCode != 204 {
		t.Fatalf("force delete running container = %d", del.StatusCode)
	}
	readBody(t, del)
	s.mu.Lock()
	_, leaked := s.logWaiters[strings.Repeat("b", 64)]
	s.mu.Unlock()
	if leaked {
		t.Fatal("logWaiters entry leaked after container delete")
	}
	readDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, followResp.Body)
		_ = followResp.Body.Close()
		close(readDone)
	}()
	select {
	case <-readDone:
	case <-time.After(2 * time.Second):
		t.Fatal("follow logs handler did not exit after container delete")
	}

	// Close 关闭并清空剩余 waiter。
	closeFollowReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/containers/waiter-close/logs?follow=1&stdout=1&tail=0", nil)
	closeResp, err := client.Do(closeFollowReq)
	if err != nil {
		t.Fatalf("follow logs for close: %v", err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		_, ok := s.logWaiters[strings.Repeat("c", 64)]
		s.mu.Unlock()
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second follow handler did not register log waiter")
		}
		time.Sleep(2 * time.Millisecond)
	}
	s.Close()
	s.mu.Lock()
	waiters := len(s.logWaiters)
	s.mu.Unlock()
	if waiters != 0 {
		t.Fatalf("logWaiters not cleared by Close: %d", waiters)
	}
	_, _ = io.Copy(io.Discard, closeResp.Body)
	_ = closeResp.Body.Close()
}

func TestFollowAfterCloseAndCloseWakesWaiters(t *testing.T) {
	s := New(WithAutoEvents(false), WithContainers(Container{ID: strings.Repeat("d", 64), Name: "closelogs", Running: true}))
	srv := s.ServeTCP(t)
	client := srv.Client()

	followCtx, cancelFollow := context.WithCancel(context.Background())
	defer cancelFollow()
	followReq, _ := http.NewRequestWithContext(followCtx, http.MethodGet, srv.URL+"/containers/closelogs/logs?follow=1&stdout=1&tail=0", nil)
	followResp, err := client.Do(followReq)
	if err != nil {
		t.Fatalf("open follow: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		s.mu.Lock()
		n := len(s.logWaiters)
		s.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("follow handler did not register log waiter")
		}
		time.Sleep(2 * time.Millisecond)
	}

	// Close 关闭并清空 waiter，已存在的 follow 被唤醒并结束。
	s.Close()
	s.mu.Lock()
	waitersAfterClose := len(s.logWaiters)
	s.mu.Unlock()
	if waitersAfterClose != 0 {
		t.Fatalf("logWaiters not cleared by Close: %d", waitersAfterClose)
	}
	followDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, followResp.Body)
		_ = followResp.Body.Close()
		close(followDone)
	}()
	select {
	case <-followDone:
	case <-time.After(2 * time.Second):
		t.Fatal("existing follow was not woken by Close")
	}

	// Close 后新 follow 返回 503 且不重新登记 waiter。
	after := doRequest(t, client, http.MethodGet, srv.URL+"/containers/closelogs/logs?follow=1&stdout=1&tail=0", nil)
	if after.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("follow after Close status = %d", after.StatusCode)
	}
	readBody(t, after)
	s.mu.Lock()
	waitersFinal := len(s.logWaiters)
	s.mu.Unlock()
	if waitersFinal != 0 {
		t.Fatalf("logWaiters repopulated after Close: %d", waitersFinal)
	}
	// Close 后 AppendLog 失败且不重建 waiter。
	if err := s.AppendLog("closelogs", 1, "after-close"); err == nil {
		t.Fatal("AppendLog after Close returned nil error")
	}
	s.mu.Lock()
	waitersAfterAppend := len(s.logWaiters)
	s.mu.Unlock()
	if waitersAfterAppend != 0 {
		t.Fatalf("logWaiters repopulated by AppendLog after Close: %d", waitersAfterAppend)
	}
}

func TestRequestBodyLimitAndFaultMatchReentrant(t *testing.T) {
	s := New(WithAutoEvents(false))
	srv := s.ServeTCP(t)
	client := &http.Client{Timeout: 10 * time.Second}

	// Fault.Match 在锁外执行：回调内访问 Requests 不应死锁。
	s.Inject(Fault{
		Match: func(r *http.Request) bool {
			_ = s.Requests()
			_ = s.SubscriberCount()
			return r.URL.Path == "/version"
		},
		Status: http.StatusTeapot,
		Body:   `{"message":"teapot"}`,
	})
	resp := doRequest(t, client, http.MethodGet, srv.URL+"/version", nil)
	if resp.StatusCode != http.StatusTeapot || !strings.Contains(decodeError(t, resp), "teapot") {
		t.Fatalf("reentrant fault match = %d", resp.StatusCode)
	}
	s.ClearFaults()

	// 请求体超限：413 Docker 错误 JSON，审计截断且不超过 1 MiB。
	oversized := bytes.Repeat([]byte("x"), maxRequestBodyBytes+1)
	resp = doRequest(t, client, http.MethodPost, srv.URL+"/containers/create", oversized)
	if resp.StatusCode != http.StatusRequestEntityTooLarge || decodeError(t, resp) != "request body too large" {
		t.Fatalf("oversized body status = %d", resp.StatusCode)
	}
	reqs := s.Requests()
	last := reqs[len(reqs)-1]
	if !last.BodyTruncated || len(last.Body) > maxAuditBody {
		t.Fatalf("oversized audit record = truncated=%v len=%d", last.BodyTruncated, len(last.Body))
	}
	// 之后正常请求仍可用（版本/列表）。
	okResp := doRequest(t, client, http.MethodGet, srv.URL+"/containers/json", nil)
	if okResp.StatusCode != 200 {
		t.Fatalf("list after oversized body = %d", okResp.StatusCode)
	}
	readBody(t, okResp)
}

func TestNoGoroutineLeakAfterClose(t *testing.T) {
	runtime.GC()
	baseline := runtime.NumGoroutine()
	s := New(WithAutoEvents(false), WithImages(Image{RepoTags: []string{"nginx"}}))
	srv := httptest.NewServer(s.Handler())
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Get(srv.URL + "/_ping")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	ctx, cancel := context.WithCancel(context.Background())
	evReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events", nil)
	evResp, err := client.Do(evReq)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.WaitSubscribers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	logReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/events", nil)
	_ = logReq
	cancel()
	_ = evResp.Body.Close()
	s.Close()
	srv.Close()
	client.CloseIdleConnections()

	deadline := time.Now().Add(2 * time.Second)
	for {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines leaked: baseline=%d now=%d", baseline, runtime.NumGoroutine())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
