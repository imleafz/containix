package fakedocker

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (s *Server) handleContainers(w http.ResponseWriter, r *http.Request) {
	parts, ok := splitAfter(r.URL.Path, "/containers")
	if !ok {
		writeError(w, http.StatusNotFound, "page not found")
		return
	}
	if len(parts) == 0 {
		writeError(w, http.StatusNotFound, "page not found")
		return
	}
	if len(parts) == 1 {
		switch parts[0] {
		case "json":
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			s.handleContainerList(w, r)
		case "create":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			s.handleContainerCreate(w, r)
		case "prune":
			if r.Method != http.MethodPost {
				writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
				return
			}
			s.handleContainerPrune(w, r)
		default:
			if r.Method == http.MethodDelete {
				s.handleContainerDelete(w, r, parts[0])
				return
			}
			writeError(w, http.StatusNotFound, "page not found")
		}
		return
	}
	if len(parts) != 2 {
		writeError(w, http.StatusNotFound, "page not found")
		return
	}
	id, action := parts[0], parts[1]
	switch action {
	case "json":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleContainerInspect(w, r, id)
	case "start", "stop", "restart", "kill", "pause", "unpause":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleContainerAction(w, r, id, action)
	case "rename":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleContainerRename(w, r, id)
	case "logs":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleContainerLogs(w, r, id)
	case "stats":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleContainerStats(w, r, id)
	case "exec":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleExecCreate(w, r, id)
	case "attach":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleContainerAttach(w, r, id)
	default:
		writeError(w, http.StatusNotFound, "page not found")
	}
}

func splitAfter(path, prefix string) ([]string, bool) {
	if path == prefix {
		return nil, true
	}
	if !strings.HasPrefix(path, prefix+"/") {
		return nil, false
	}
	rest := strings.TrimPrefix(path, prefix+"/")
	if rest == "" {
		return nil, true
	}
	return strings.Split(rest, "/"), true
}

func (s *Server) resolveContainerLocked(ref string) *Container {
	if ref == "" {
		return nil
	}
	if c, ok := s.containers[ref]; ok {
		return c
	}
	name := strings.TrimPrefix(ref, "/")
	if id, ok := s.containerNames[name]; ok {
		return s.containers[id]
	}
	var found *Container
	matches := 0
	for id, c := range s.containers {
		if strings.HasPrefix(id, ref) {
			found = c
			matches++
		}
	}
	if matches == 1 {
		return found
	}
	return nil
}

func (s *Server) resolveImageLocked(ref string) *Image {
	if ref == "" {
		return nil
	}
	if img, ok := s.images[ref]; ok {
		return img
	}
	if !strings.HasPrefix(ref, "sha256:") {
		if img, ok := s.images["sha256:"+ref]; ok {
			return img
		}
	}
	normalized := normalizeImageRef(ref)
	for _, img := range s.images {
		for _, tag := range img.RepoTags {
			if tag == ref || normalizeImageRef(tag) == normalized {
				return img
			}
		}
		for _, digest := range img.RepoDigests {
			if digest == ref {
				return img
			}
		}
	}
	var found *Image
	matches := 0
	for id, img := range s.images {
		if strings.HasPrefix(id, ref) || strings.HasPrefix(strings.TrimPrefix(id, "sha256:"), ref) {
			found = img
			matches++
		}
	}
	if len(ref) >= 4 && matches == 1 {
		return found
	}
	return nil
}

func normalizeImageRef(ref string) string {
	// 无 tag 且无 digest（最后一段冒号后无内容或不存在冒号）时 Docker 默认 :latest。
	lastSlash := strings.LastIndexByte(ref, '/')
	lastColon := strings.LastIndexByte(ref, ':')
	if lastColon <= lastSlash || strings.Contains(ref[lastColon+1:], "/") {
		return ref + ":latest"
	}
	return ref
}

func containerStateString(c *Container) string {
	switch {
	case c.Paused:
		return "paused"
	case c.Running:
		return "running"
	case c.ExitCode != 0:
		return "exited"
	case !c.FinishedAt.IsZero():
		return "exited"
	default:
		return "created"
	}
}

func containerStatusString(c *Container) string {
	switch containerStateString(c) {
	case "running":
		return "Up 1 second"
	case "paused":
		return "Up 1 second (Paused)"
	case "exited":
		return fmt.Sprintf("Exited (%d) 1 second ago", c.ExitCode)
	default:
		return "Created"
	}
}

func (s *Server) handleContainerList(w http.ResponseWriter, r *http.Request) {
	all := queryBool(r, "all", false)
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	list := make([]*Container, 0, len(s.containers))
	for _, c := range s.containers {
		list = append(list, c)
	}
	snapshots := make([]Container, len(list))
	for i, c := range list {
		snapshots[i] = cloneContainer(*c)
	}
	s.mu.Unlock()

	sort.Slice(snapshots, func(i, j int) bool {
		if !snapshots[i].CreatedAt.Equal(snapshots[j].CreatedAt) {
			return snapshots[i].CreatedAt.After(snapshots[j].CreatedAt)
		}
		return snapshots[i].ID < snapshots[j].ID
	})
	out := make([]map[string]any, 0, len(snapshots))
	for i := range snapshots {
		c := &snapshots[i]
		if !all && !c.Running {
			continue
		}
		if !matchFilters(filters, func(key, value string) bool {
			switch key {
			case "label":
				return matchLabelFilter(c.Labels, value)
			case "name":
				return strings.Contains(c.Name, strings.TrimPrefix(value, "/"))
			case "id":
				return strings.HasPrefix(c.ID, value)
			case "status":
				return containerStateString(c) == value
			case "ancestor":
				return c.Image == value || c.ImageID == value
			default:
				return false
			}
		}) {
			continue
		}
		networks := map[string]any{}
		for _, netName := range c.Networks {
			networks[netName] = map[string]any{"NetworkID": netName, "IPAddress": "172.18.0.2", "Gateway": "172.18.0.1"}
		}
		labels := c.Labels
		if labels == nil {
			labels = map[string]string{}
		}
		out = append(out, map[string]any{
			"Id":      c.ID,
			"Names":   []string{"/" + c.Name},
			"Image":   c.Image,
			"ImageID": c.ImageID,
			"Command": c.Command,
			"Created": c.CreatedAt.Unix(),
			"Ports":   []any{},
			"Labels":  labels,
			"State":   containerStateString(c),
			"Status":  containerStatusString(c),
			"HostConfig": map[string]any{
				"NetworkMode": "default",
			},
			"NetworkSettings": map[string]any{"Networks": networks},
			"Mounts":          c.Mounts,
			"SizeRw":          0,
			"SizeRootFs":      0,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func matchLabelFilter(labels map[string]string, expr string) bool {
	if idx := strings.IndexByte(expr, '='); idx >= 0 {
		return labels[expr[:idx]] == expr[idx+1:]
	}
	_, ok := labels[expr]
	return ok
}

type containerCreateRequest struct {
	Image        string            `json:"Image"`
	Cmd          []string          `json:"Cmd"`
	Entrypoint   []string          `json:"Entrypoint"`
	Env          []string          `json:"Env"`
	Labels       map[string]string `json:"Labels"`
	Tty          bool              `json:"Tty"`
	OpenStdin    bool              `json:"OpenStdin"`
	AttachStdin  bool              `json:"AttachStdin"`
	AttachStdout bool              `json:"AttachStdout"`
	AttachStderr bool              `json:"AttachStderr"`
	Hostname     string            `json:"Hostname"`
	User         string            `json:"User"`
	WorkingDir   string            `json:"WorkingDir"`
	HostConfig   map[string]any    `json:"HostConfig"`
}

func (s *Server) handleContainerCreate(w http.ResponseWriter, r *http.Request) {
	var req containerCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(req.Image) == "" {
		writeError(w, http.StatusBadRequest, "invalid image name")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	img := s.resolveImageLocked(req.Image)
	if img == nil {
		writeError(w, http.StatusNotFound, "No such image: "+req.Image)
		return
	}
	name := strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("name")), "/")
	if name != "" {
		if _, exists := s.containerNames[name]; exists {
			writeError(w, http.StatusConflict, fmt.Sprintf("Conflict. The container name %q is already in use by container %q. You have to remove (or rename) that container to be able to reuse that name.", "/"+name, s.containerNames[name]))
			return
		}
	} else {
		name = s.uniqueContainerNameLocked(fmt.Sprintf("container-%d", s.seq+1))
	}
	id := s.nextHexLocked("container")
	now := s.now().UTC()
	command := strings.Join(req.Cmd, " ")
	c := &Container{
		ID:         id,
		Name:       name,
		Image:      req.Image,
		ImageID:    img.ID,
		Command:    command,
		Cmd:        append([]string(nil), req.Cmd...),
		Entrypoint: append([]string(nil), req.Entrypoint...),
		Env:        append([]string(nil), req.Env...),
		Labels:     cloneStringMap(req.Labels),
		Tty:        req.Tty,
		OpenStdin:  req.OpenStdin,
		CreatedAt:  now,
		Networks:   []string{"bridge"},
		Hostname:   req.Hostname,
		User:       req.User,
		WorkingDir: req.WorkingDir,
		HostConfig: cloneAnyMap(req.HostConfig),
		Mounts:     mountsFromHostConfig(req.HostConfig),
	}
	if len(c.Cmd) == 0 {
		c.Command = ""
	}
	s.containers[id] = c
	s.containerNames[name] = id
	s.emitContainerLocked("create", id, c.Image, name, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"Id": id, "Warnings": []string{}})
}

func mountsFromHostConfig(hc map[string]any) []Mount {
	if hc == nil {
		return nil
	}
	var out []Mount
	if raw, ok := hc["Binds"].([]any); ok {
		for _, item := range raw {
			spec, _ := item.(string)
			if spec == "" {
				continue
			}
			parts := strings.Split(spec, ":")
			if len(parts) < 2 {
				continue
			}
			m := Mount{Type: "bind", Source: parts[0], Destination: parts[1], Name: parts[0]}
			if !strings.HasPrefix(parts[0], "/") {
				m.Type = "volume"
			}
			if len(parts) >= 3 {
				m.Mode = parts[2]
			}
			out = append(out, m)
		}
	}
	if raw, ok := hc["Mounts"].([]any); ok {
		for _, item := range raw {
			obj, _ := item.(map[string]any)
			if obj == nil {
				continue
			}
			typ, _ := obj["Type"].(string)
			src, _ := obj["Source"].(string)
			dst, _ := obj["Target"].(string)
			if dst == "" {
				dst, _ = obj["Destination"].(string)
			}
			m := Mount{Type: typ, Source: src, Destination: dst}
			if name, ok := obj["Name"].(string); ok {
				m.Name = name
			}
			if m.Name == "" && typ == "volume" {
				m.Name = src
			}
			if m.Type == "" {
				m.Type = "volume"
			}
			out = append(out, m)
		}
	}
	return out
}

func (s *Server) handleContainerInspect(w http.ResponseWriter, r *http.Request, ref string) {
	s.mu.Lock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	cp := cloneContainer(*c)
	imageID := c.ImageID
	s.mu.Unlock()

	path := ""
	args := []string{}
	if len(cp.Cmd) > 0 {
		path = cp.Cmd[0]
		args = cp.Cmd[1:]
	}
	if path == "" && len(cp.Entrypoint) > 0 {
		path = cp.Entrypoint[0]
		args = append(append([]string{}, cp.Entrypoint[1:]...), cp.Cmd...)
	}
	networks := map[string]any{}
	for _, name := range cp.Networks {
		networks[name] = map[string]any{
			"NetworkID":   name,
			"EndpointID":  "endpoint-" + compactID(cp.ID),
			"Gateway":     "172.18.0.1",
			"IPAddress":   "172.18.0.2",
			"IPPrefixLen": 16,
		}
	}
	finishedAt := "0001-01-01T00:00:00Z"
	if !cp.FinishedAt.IsZero() {
		finishedAt = cp.FinishedAt.UTC().Format(time.RFC3339Nano)
	}
	startedAt := "0001-01-01T00:00:00Z"
	if !cp.StartedAt.IsZero() {
		startedAt = cp.StartedAt.UTC().Format(time.RFC3339Nano)
	}
	pid := 0
	if cp.Running {
		pid = 4242
	}
	env := cp.Env
	if env == nil {
		env = []string{}
	}
	cmdList := cp.Cmd
	if cmdList == nil {
		cmdList = []string{}
	}
	entrypoint := cp.Entrypoint
	if entrypoint == nil {
		entrypoint = []string{}
	}
	labels := cp.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	hostConfig := cp.HostConfig
	if hostConfig == nil {
		hostConfig = map[string]any{}
	}
	mounts := cp.Mounts
	if mounts == nil {
		mounts = []Mount{}
	}
	inspect := map[string]any{
		"Id":      cp.ID,
		"Created": cp.CreatedAt.UTC().Format(time.RFC3339Nano),
		"Path":    path,
		"Args":    args,
		"State": map[string]any{
			"Status":     containerStateString(&cp),
			"Running":    cp.Running,
			"Paused":     cp.Paused,
			"Restarting": false,
			"OOMKilled":  false,
			"Dead":       false,
			"Pid":        pid,
			"ExitCode":   cp.ExitCode,
			"Error":      "",
			"StartedAt":  startedAt,
			"FinishedAt": finishedAt,
		},
		"Image":        imageID,
		"Name":         "/" + cp.Name,
		"RestartCount": 0,
		"Driver":       "overlay2",
		"Platform":     "linux",
		"Mounts":       mounts,
		"Config": map[string]any{
			"Hostname":     cp.Hostname,
			"Domainname":   "",
			"User":         cp.User,
			"AttachStdin":  false,
			"AttachStdout": false,
			"AttachStderr": false,
			"Tty":          cp.Tty,
			"OpenStdin":    cp.OpenStdin,
			"StdinOnce":    false,
			"Env":          env,
			"Cmd":          cmdList,
			"Image":        cp.Image,
			"Volumes":      map[string]any{},
			"WorkingDir":   cp.WorkingDir,
			"Entrypoint":   entrypoint,
			"OnBuild":      nil,
			"Labels":       labels,
		},
		"HostConfig": hostConfig,
		"NetworkSettings": map[string]any{
			"Bridge":   "",
			"Ports":    map[string]any{},
			"Networks": networks,
		},
	}
	writeJSON(w, http.StatusOK, inspect)
}

func compactID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func (s *Server) handleContainerAction(w http.ResponseWriter, r *http.Request, ref, action string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	now := s.now().UTC()
	switch action {
	case "start":
		if c.Running && !c.Paused {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		c.Running = true
		c.Paused = false
		c.ExitCode = 0
		c.StartedAt = now
		c.FinishedAt = time.Time{}
		s.emitContainerLocked("start", c.ID, c.Image, c.Name, nil)
	case "stop":
		if !c.Running && !c.Paused {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		c.Running = false
		c.Paused = false
		c.FinishedAt = now
		s.emitContainerLocked("die", c.ID, c.Image, c.Name, map[string]string{"exitCode": strconv.Itoa(c.ExitCode)})
		s.emitContainerLocked("stop", c.ID, c.Image, c.Name, nil)
	case "restart":
		if c.Paused {
			writeError(w, http.StatusConflict, "Cannot restart container: container is paused")
			return
		}
		c.Running = true
		c.Paused = false
		c.ExitCode = 0
		c.StartedAt = now
		c.FinishedAt = time.Time{}
		s.emitContainerLocked("restart", c.ID, c.Image, c.Name, nil)
	case "kill":
		if !c.Running {
			writeError(w, http.StatusConflict, fmt.Sprintf("Cannot kill container: %s: Container %s is not running", ref, c.ID))
			return
		}
		c.Running = false
		c.ExitCode = 137
		c.FinishedAt = now
		s.emitContainerLocked("kill", c.ID, c.Image, c.Name, nil)
	case "pause":
		if !c.Running || c.Paused {
			writeError(w, http.StatusConflict, fmt.Sprintf("Cannot pause container %s: container is not running or already paused", c.ID))
			return
		}
		c.Paused = true
		s.emitContainerLocked("pause", c.ID, c.Image, c.Name, nil)
	case "unpause":
		if !c.Paused {
			writeError(w, http.StatusConflict, fmt.Sprintf("Cannot unpause container %s: container is not paused", c.ID))
			return
		}
		c.Paused = false
		s.emitContainerLocked("unpause", c.ID, c.Image, c.Name, nil)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleContainerRename(w http.ResponseWriter, r *http.Request, ref string) {
	newName := strings.TrimPrefix(strings.TrimSpace(r.URL.Query().Get("name")), "/")
	if newName == "" {
		writeError(w, http.StatusBadRequest, "You must specify a new name for the container")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	if existing, ok := s.containerNames[newName]; ok && existing != c.ID {
		writeError(w, http.StatusConflict, fmt.Sprintf("Conflict. The container name %q is already in use by container %q.", "/"+newName, existing))
		return
	}
	delete(s.containerNames, c.Name)
	c.Name = newName
	s.containerNames[newName] = c.ID
	s.emitContainerLocked("rename", c.ID, c.Image, c.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleContainerDelete(w http.ResponseWriter, r *http.Request, ref string) {
	force := queryBool(r, "force", false)
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	if c.Running && !force {
		writeError(w, http.StatusConflict, fmt.Sprintf("You cannot remove a running container %s. Stop the container before attempting removal or force remove", c.ID))
		return
	}
	delete(s.containers, c.ID)
	delete(s.containerNames, c.Name)
	s.dropLogWaiterLocked(c.ID)
	for _, ex := range s.execs {
		if ex.containerID == c.ID {
			delete(s.execs, ex.id)
		}
	}
	s.emitContainerLocked("destroy", c.ID, c.Image, c.Name, nil)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleContainerPrune(w http.ResponseWriter, r *http.Request) {
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var deleted []string
	for id, c := range s.containers {
		if c.Running {
			continue
		}
		if !matchFilters(filters, func(key, value string) bool {
			switch key {
			case "label":
				return matchLabelFilter(c.Labels, value)
			case "label!=":
				return !matchLabelFilter(c.Labels, value)
			default:
				return false
			}
		}) {
			continue
		}
		delete(s.containers, id)
		delete(s.containerNames, c.Name)
		s.dropLogWaiterLocked(id)
		s.emitContainerLocked("destroy", id, c.Image, c.Name, map[string]string{"prune": "true"})
		deleted = append(deleted, id)
	}
	if deleted == nil {
		deleted = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ContainersDeleted": deleted, "SpaceReclaimed": 0})
}

func (s *Server) handleContainerLogs(w http.ResponseWriter, r *http.Request, ref string) {
	q := r.URL.Query()
	stdoutSet, stderrSet := q.Has("stdout"), q.Has("stderr")
	includeStdout := true
	includeStderr := true
	if stdoutSet || stderrSet {
		includeStdout = queryBool(r, "stdout", false)
		includeStderr = queryBool(r, "stderr", false)
	}
	timestamps := queryBool(r, "timestamps", false)
	follow := queryBool(r, "follow", false)
	tailRaw := strings.TrimSpace(q.Get("tail"))
	tail := -1
	if tailRaw != "" && tailRaw != "all" {
		n, err := strconv.Atoi(tailRaw)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("invalid value for tail: %q", tailRaw))
			return
		}
		tail = n
	}

	s.mu.Lock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	if follow && s.closed {
		s.mu.Unlock()
		writeError(w, http.StatusServiceUnavailable, "daemon is shutting down")
		return
	}
	tty := c.Tty
	initial := append([]LogLine(nil), c.Logs...)
	startIdx := len(c.Logs)
	delay := c.LogChunkDelay
	var waitCh <-chan struct{}
	containerID := c.ID
	s.mu.Unlock()

	filtered := make([]LogLine, 0, len(initial))
	for _, line := range initial {
		stream := line.Stream
		if stream != 2 {
			stream = 1
		}
		if stream == 1 && !includeStdout {
			continue
		}
		if stream == 2 && !includeStderr {
			continue
		}
		filtered = append(filtered, line)
	}
	if tail >= 0 && tail < len(filtered) {
		filtered = filtered[len(filtered)-tail:]
	}

	ct := "application/vnd.docker.multiplexed-stream"
	if tty {
		ct = "application/vnd.docker.raw-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	flush()

	writeLine := func(line LogLine) error {
		payload := line.Text
		if timestamps {
			ts := line.Time
			if ts.IsZero() {
				ts = s.now()
			}
			payload = ts.UTC().Format(time.RFC3339Nano) + " " + payload
		}
		return writeStreamFrame(w, tty, line.Stream, []byte(payload))
	}
	delayBetween := func() bool {
		if delay <= 0 {
			return true
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
			return true
		case <-r.Context().Done():
			return false
		case <-s.closeCh:
			return false
		}
	}
	for i, line := range filtered {
		if err := writeLine(line); err != nil {
			return
		}
		flush()
		if i < len(filtered)-1 && !delayBetween() {
			return
		}
	}
	if !follow {
		return
	}
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		cur := s.containers[containerID]
		if cur == nil {
			s.mu.Unlock()
			return
		}
		next := append([]LogLine(nil), cur.Logs[startIdx:]...)
		startIdx += len(next)
		delay = cur.LogChunkDelay
		waitCh = s.logWaitLocked(containerID)
		s.mu.Unlock()
		for _, line := range next {
			stream := line.Stream
			if stream != 2 {
				stream = 1
			}
			if (stream == 1 && !includeStdout) || (stream == 2 && !includeStderr) {
				continue
			}
			if err := writeLine(line); err != nil {
				return
			}
			flush()
			if !delayBetween() {
				return
			}
		}
		select {
		case <-r.Context().Done():
			return
		case <-s.closeCh:
			return
		case <-waitCh:
		}
	}
}

func writeStreamFrame(w io.Writer, tty bool, stream int, payload []byte) error {
	if tty {
		_, err := w.Write(payload)
		return err
	}
	if stream != 2 {
		stream = 1
	}
	var header [8]byte
	header[0] = byte(stream)
	binary.BigEndian.PutUint32(header[4:8], uint32(len(payload)))
	if _, err := w.Write(header[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func (s *Server) handleContainerStats(w http.ResponseWriter, r *http.Request, ref string) {
	stream := queryBool(r, "stream", false)
	s.mu.Lock()
	c := s.resolveContainerLocked(ref)
	if c == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such container: "+ref)
		return
	}
	id, name := c.ID, c.Name
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	writeStats := func() bool {
		now := s.now().UTC().Format(time.RFC3339Nano)
		stats := map[string]any{
			"read":       now,
			"preread":    now,
			"pids_stats": map[string]any{"current": 1},
			"blkio_stats": map[string]any{
				"io_service_bytes_recursive": []any{},
				"sectors_recursive":          0,
			},
			"num_procs":     1,
			"storage_stats": map[string]any{},
			"cpu_stats": map[string]any{
				"cpu_usage": map[string]any{
					"total_usage":         1000,
					"percpu_usage":        []uint64{1000},
					"usage_in_kernelmode": 0,
					"usage_in_usermode":   1000,
				},
				"system_cpu_usage": 10000,
				"online_cpus":      1,
				"throttling_data":  map[string]any{},
			},
			"precpu_stats": map[string]any{
				"cpu_usage": map[string]any{
					"total_usage":         500,
					"usage_in_kernelmode": 0,
					"usage_in_usermode":   500,
				},
				"system_cpu_usage": 5000,
				"online_cpus":      1,
				"throttling_data":  map[string]any{},
			},
			"memory_stats": map[string]any{
				"usage": 1024,
				"max":   2048,
				"stats": map[string]any{"cache": 0, "rss": 1024},
			},
			"name": "/" + name,
			"id":   id,
			"networks": map[string]any{
				"eth0": map[string]any{"rx_bytes": 0, "tx_bytes": 0, "rx_packets": 0, "tx_packets": 0, "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0},
			},
		}
		if _, err := fmt.Fprintln(w, mustJSONLine(stats)); err != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}
	if !stream {
		_ = writeStats()
		return
	}
	if !writeStats() {
		return
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.closeCh:
			return
		case <-ticker.C:
			if !writeStats() {
				return
			}
		}
	}
}

func mustJSONLine(v any) string {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return string(data)
}
