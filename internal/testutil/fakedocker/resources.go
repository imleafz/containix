package fakedocker

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

func (s *Server) handleImages(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/images" {
		writeError(w, http.StatusNotFound, "page not found")
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/images/")
	switch rest {
	case "json":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleImageList(w, r)
		return
	case "create":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleImagePull(w, r)
		return
	case "prune":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleImagePrune(w, r)
		return
	}
	if strings.HasSuffix(rest, "/json") {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleImageInspect(w, r, strings.TrimSuffix(rest, "/json"))
		return
	}
	if strings.HasSuffix(rest, "/tag") {
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleImageTag(w, r, strings.TrimSuffix(rest, "/tag"))
		return
	}
	if strings.HasSuffix(rest, "/get") {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleImageExport(w, r, strings.TrimSuffix(rest, "/get"))
		return
	}
	if r.Method == http.MethodDelete {
		s.handleImageDelete(w, r, rest)
		return
	}
	writeError(w, http.StatusNotFound, "page not found")
}

func imageSummary(img *Image) map[string]any {
	tags := img.RepoTags
	if tags == nil {
		tags = []string{}
	}
	digests := img.RepoDigests
	if digests == nil {
		digests = []string{}
	}
	labels := img.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	return map[string]any{
		"Id":          img.ID,
		"ParentId":    img.ParentID,
		"RepoTags":    tags,
		"RepoDigests": digests,
		"Created":     img.CreatedAt.Unix(),
		"Size":        img.Size,
		"SharedSize":  -1,
		"VirtualSize": img.Size,
		"Labels":      labels,
		"Containers":  -1,
	}
}

func (s *Server) handleImageList(w http.ResponseWriter, r *http.Request) {
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	out := make([]map[string]any, 0, len(s.images))
	for _, img := range s.images {
		if !matchFilters(filters, func(key, value string) bool {
			switch key {
			case "label":
				return matchLabelFilter(img.Labels, value)
			case "dangling":
				return (value == "true") == (len(img.RepoTags) == 0 && len(img.RepoDigests) == 0)
			default:
				return false
			}
		}) {
			continue
		}
		out = append(out, imageSummary(img))
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["Id"]) < fmt.Sprint(out[j]["Id"]) })
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleImageInspect(w http.ResponseWriter, r *http.Request, ref string) {
	s.mu.Lock()
	img := s.resolveImageLocked(ref)
	if img == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such image: "+ref)
		return
	}
	cp := cloneImage(*img)
	s.mu.Unlock()
	tags := cp.RepoTags
	if tags == nil {
		tags = []string{}
	}
	digests := cp.RepoDigests
	if digests == nil {
		digests = []string{}
	}
	labels := cp.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"Id":              cp.ID,
		"RepoTags":        tags,
		"RepoDigests":     digests,
		"Parent":          cp.ParentID,
		"Comment":         "",
		"Created":         cp.CreatedAt.UTC().Format(time.RFC3339Nano),
		"Container":       "",
		"ContainerConfig": map[string]any{},
		"DockerVersion":   "27.5.1",
		"Author":          "",
		"Config": map[string]any{
			"Hostname":     "",
			"Domainname":   "",
			"User":         "",
			"AttachStdin":  false,
			"AttachStdout": false,
			"AttachStderr": false,
			"Tty":          false,
			"OpenStdin":    false,
			"StdinOnce":    false,
			"Env":          []string{},
			"Cmd":          []string{},
			"Image":        "",
			"Volumes":      nil,
			"WorkingDir":   "",
			"Entrypoint":   nil,
			"OnBuild":      nil,
			"Labels":       labels,
		},
		"Architecture": "amd64",
		"Os":           "linux",
		"Size":         cp.Size,
		"VirtualSize":  cp.Size,
		"GraphDriver":  map[string]any{"Data": map[string]any{}, "Name": "overlay2"},
		"RootFS":       map[string]any{"Type": "layers", "Layers": []string{}},
		"Metadata":     map[string]any{"LastTagTime": "0001-01-01T00:00:00Z"},
	})
}

func (s *Server) handleImagePull(w http.ResponseWriter, r *http.Request) {
	fromImage := strings.TrimSpace(r.URL.Query().Get("fromImage"))
	if fromImage == "" {
		writeError(w, http.StatusBadRequest, "invalid reference format: fromImage is required")
		return
	}
	tag := strings.TrimSpace(r.URL.Query().Get("tag"))
	full := fromImage
	if tag != "" {
		full = fromImage + ":" + tag
	} else if !strings.Contains(fromImage, "@") && !imageRefHasTag(fromImage) {
		tag = "latest"
		full = fromImage + ":latest"
	} else {
		tag = tagFromRef(fromImage)
	}
	repo := strings.TrimSuffix(full, ":"+tag)
	if idx := strings.LastIndex(full, "@"); idx >= 0 {
		repo = full[:idx]
		tag = ""
	}

	s.mu.Lock()
	img := s.resolveImageLocked(full)
	if img == nil {
		img = &Image{
			ID:        "sha256:" + s.nextHexLocked("image"),
			RepoTags:  []string{full},
			Labels:    map[string]string{},
			CreatedAt: s.now().UTC(),
			Size:      1024,
		}
		s.images[img.ID] = img
	}
	digest := strings.TrimPrefix(img.ID, "sha256:")
	s.emitLocked(Event{
		Type:   "image",
		Action: "pull",
		Actor:  Actor{ID: full, Attributes: map[string]string{"name": full}},
	})
	s.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	send := func(v any) bool {
		if err := enc.Encode(v); err != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}
	if !send(map[string]any{"status": "Pulling from " + repo, "id": tag}) {
		return
	}
	if !send(map[string]any{"status": "Digest: sha256:" + digest}) {
		return
	}
	if !send(map[string]any{"status": "Status: Downloaded newer image for " + full}) {
		return
	}
}

func imageRefHasTag(ref string) bool {
	if strings.Contains(ref, "@") {
		return true
	}
	lastSlash := strings.LastIndexByte(ref, '/')
	lastColon := strings.LastIndexByte(ref, ':')
	return lastColon > lastSlash
}

func tagFromRef(ref string) string {
	if idx := strings.LastIndex(ref, "@"); idx >= 0 {
		return ""
	}
	lastSlash := strings.LastIndexByte(ref, '/')
	lastColon := strings.LastIndexByte(ref, ':')
	if lastColon > lastSlash {
		return ref[lastColon+1:]
	}
	return "latest"
}

func (s *Server) handleImageTag(w http.ResponseWriter, r *http.Request, ref string) {
	repo := strings.TrimSpace(r.URL.Query().Get("repo"))
	if repo == "" {
		writeError(w, http.StatusBadRequest, "repository name is required")
		return
	}
	tag := strings.TrimSpace(r.URL.Query().Get("tag"))
	if tag == "" {
		tag = "latest"
	}
	newTag := repo + ":" + tag
	s.mu.Lock()
	defer s.mu.Unlock()
	img := s.resolveImageLocked(ref)
	if img == nil {
		writeError(w, http.StatusNotFound, "No such image: "+ref)
		return
	}
	// 同一 tag 不允许同时指向多个镜像：先从其它镜像移除。
	for _, other := range s.images {
		if other.ID == img.ID {
			continue
		}
		filtered := other.RepoTags[:0]
		for _, existing := range other.RepoTags {
			if existing != newTag {
				filtered = append(filtered, existing)
			}
		}
		other.RepoTags = filtered
	}
	found := false
	for _, existing := range img.RepoTags {
		if existing == newTag {
			found = true
			break
		}
	}
	if !found {
		img.RepoTags = append(img.RepoTags, newTag)
	}
	s.emitLocked(Event{Type: "image", Action: "tag", Actor: Actor{ID: img.ID, Attributes: map[string]string{"name": newTag}}})
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) handleImageExport(w http.ResponseWriter, r *http.Request, ref string) {
	s.mu.Lock()
	img := s.resolveImageLocked(ref)
	if img == nil {
		s.mu.Unlock()
		writeError(w, http.StatusNotFound, "No such image: "+ref)
		return
	}
	tarBytes := append([]byte(nil), img.Tar...)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(tarBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(tarBytes)
}

func removeImageRef(slice []string, target string) []string {
	out := make([]string, 0, len(slice))
	for _, item := range slice {
		if item != target {
			out = append(out, item)
		}
	}
	return out
}

// findImageReferenceLocked 解析 delete-by-reference 的 tag 或 digest 引用：
// 含 "@" 的引用只匹配 RepoDigests；无 "@" 的引用匹配 RepoTags（无 tag 时按 :latest
// 归一化）。镜像 ID/短 ID 不在此处解析，由 resolveImageByIDLocked 处理。
func (s *Server) findImageReferenceLocked(ref string) (img *Image, kind, value string) {
	if strings.Contains(ref, "@") {
		for _, candidate := range s.images {
			for _, digest := range candidate.RepoDigests {
				if digest == ref {
					return candidate, "digest", digest
				}
			}
		}
		return nil, "", ""
	}
	candidates := []string{ref}
	if !imageRefHasTag(ref) {
		candidates = append(candidates, ref+":latest")
	}
	for _, candidate := range s.images {
		for _, tag := range candidate.RepoTags {
			for _, wanted := range candidates {
				if tag == wanted {
					return candidate, "tag", tag
				}
			}
		}
	}
	return nil, "", ""
}

func (s *Server) resolveImageByIDLocked(ref string) *Image {
	if img, ok := s.images[ref]; ok {
		return img
	}
	if !strings.HasPrefix(ref, "sha256:") {
		if img, ok := s.images["sha256:"+ref]; ok {
			return img
		}
	}
	if len(ref) < 4 {
		return nil
	}
	var found *Image
	matches := 0
	for id, img := range s.images {
		if strings.HasPrefix(id, ref) || strings.HasPrefix(strings.TrimPrefix(id, "sha256:"), ref) {
			found = img
			matches++
		}
	}
	if matches == 1 {
		return found
	}
	return nil
}

func (s *Server) firstContainerUsingImageLocked(imageID string) *Container {
	for _, c := range s.containers {
		if c.ImageID == imageID {
			return c
		}
	}
	return nil
}

// handleImageDelete 删除镜像：
//   - 按 tag 或 digest 引用删除：统一解析引用并仅移除对应 RepoTags/RepoDigests 条目，
//     返回该条目的 Untagged；只要 RepoTags 与 RepoDigests 仍有任一引用就保留镜像；
//     最后一个引用被移除时才删除镜像并追加 Deleted（被容器占用且未 force 时 409 且不改动）；
//   - 按镜像 ID/短 ID 删除：未 force 时若引用数（RepoTags+RepoDigests）>1 返回 409
//     "referenced in multiple repositories"，被容器占用返回 409 "being used by container"；
//     仅单引用且未被容器使用时删除全部 tag/digest 与镜像；force 时忽略上述两项检查并清空全部引用后删除
//     （简化：不阻止/标记仍引用该镜像的容器，运行中容器继续保留原 ImageID）。
func (s *Server) handleImageDelete(w http.ResponseWriter, r *http.Request, ref string) {
	force := queryBool(r, "force", false)
	type imageDeleteItem struct {
		Untagged string `json:"Untagged,omitempty"`
		Deleted  string `json:"Deleted,omitempty"`
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if img, kind, value := s.findImageReferenceLocked(ref); img != nil {
		remainingTags := append([]string(nil), img.RepoTags...)
		remainingDigests := append([]string(nil), img.RepoDigests...)
		switch kind {
		case "tag":
			remainingTags = removeImageRef(remainingTags, value)
		case "digest":
			remainingDigests = removeImageRef(remainingDigests, value)
		}
		if len(remainingTags)+len(remainingDigests) == 0 {
			if c := s.firstContainerUsingImageLocked(img.ID); c != nil && !force {
				writeError(w, http.StatusConflict, fmt.Sprintf("conflict: unable to delete %s (must be forced) - image is being used by container %s", compactID(img.ID), compactID(c.ID)))
				return
			}
		}
		items := []imageDeleteItem{{Untagged: value}}
		if len(remainingTags)+len(remainingDigests) > 0 {
			img.RepoTags = remainingTags
			img.RepoDigests = remainingDigests
			s.emitLocked(Event{Type: "image", Action: "untag", Actor: Actor{ID: img.ID, Attributes: map[string]string{"name": value}}})
			writeJSON(w, http.StatusOK, items)
			return
		}
		img.RepoTags = nil
		img.RepoDigests = nil
		delete(s.images, img.ID)
		items = append(items, imageDeleteItem{Deleted: img.ID})
		s.emitLocked(Event{Type: "image", Action: "delete", Actor: Actor{ID: img.ID, Attributes: map[string]string{"name": ref}}})
		writeJSON(w, http.StatusOK, items)
		return
	}

	img := s.resolveImageByIDLocked(ref)
	if img == nil {
		writeError(w, http.StatusNotFound, "No such image: "+ref)
		return
	}
	if !force {
		// 与 Moby 语义一致：按 ID/短 ID 删除多引用（tag/digest 合计 >1）镜像
		// 未 force 时返回 409；仅单引用且未被容器使用时可直接删除。
		if refs := len(img.RepoTags) + len(img.RepoDigests); refs > 1 {
			writeError(w, http.StatusConflict, fmt.Sprintf("conflict: unable to delete %s (must be forced) - image is referenced in multiple repositories", compactID(img.ID)))
			return
		}
		if c := s.firstContainerUsingImageLocked(img.ID); c != nil {
			writeError(w, http.StatusConflict, fmt.Sprintf("conflict: unable to delete %s (must be forced) - image is being used by container %s", compactID(img.ID), compactID(c.ID)))
			return
		}
	}
	items := make([]imageDeleteItem, 0, len(img.RepoTags)+len(img.RepoDigests)+1)
	for _, tag := range img.RepoTags {
		items = append(items, imageDeleteItem{Untagged: tag})
	}
	for _, digest := range img.RepoDigests {
		items = append(items, imageDeleteItem{Untagged: digest})
	}
	items = append(items, imageDeleteItem{Deleted: img.ID})
	delete(s.images, img.ID)
	s.emitLocked(Event{Type: "image", Action: "delete", Actor: Actor{ID: img.ID, Attributes: map[string]string{"name": ref}}})
	writeJSON(w, http.StatusOK, items)
}

func (s *Server) handleImagePrune(w http.ResponseWriter, r *http.Request) {
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	inUse := map[string]bool{}
	for _, c := range s.containers {
		if c.ImageID != "" {
			inUse[c.ImageID] = true
		}
	}
	type deletedItem struct {
		Deleted string `json:"Deleted,omitempty"`
	}
	deleted := []deletedItem{}
	for id, img := range s.images {
		// 与删除/列表一致：只要仍存在 tag 或 digest 引用（或被容器引用）就不是 dangling，
		// prune 不清理；仅 RepoTags 与 RepoDigests 均为空时才可 prune。
		if len(img.RepoTags) != 0 || len(img.RepoDigests) != 0 || inUse[id] {
			continue
		}
		if !matchFilters(filters, func(key, value string) bool {
			if key == "label" {
				return matchLabelFilter(img.Labels, value)
			}
			return false
		}) {
			continue
		}
		delete(s.images, id)
		deleted = append(deleted, deletedItem{Deleted: id})
		s.emitLocked(Event{Type: "image", Action: "delete", Actor: Actor{ID: id}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ImagesDeleted": deleted, "SpaceReclaimed": 0})
}

// ---------------- networks ----------------

func (s *Server) resolveNetworkLocked(ref string) *Network {
	if ref == "" {
		return nil
	}
	if n, ok := s.networks[ref]; ok {
		return n
	}
	for _, n := range s.networks {
		if n.Name == ref {
			return n
		}
	}
	var found *Network
	matches := 0
	for id, n := range s.networks {
		if strings.HasPrefix(id, ref) {
			found = n
			matches++
		}
	}
	if len(ref) >= 4 && matches == 1 {
		return found
	}
	return nil
}

func networkInspect(n *Network) map[string]any {
	containers := map[string]any{}
	for id, ep := range n.Containers {
		ip := ep.IPv4Address
		if ip != "" && !strings.Contains(ip, "/") {
			ip += "/16"
		}
		containers[id] = map[string]any{
			"Name":        ep.Name,
			"EndpointID":  "endpoint-" + compactID(id),
			"MacAddress":  "02:42:ac:12:00:02",
			"IPv4Address": ip,
			"IPv6Address": "",
		}
	}
	labels := n.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	options := n.Options
	if options == nil {
		options = map[string]string{}
	}
	return map[string]any{
		"Name":       n.Name,
		"Id":         n.ID,
		"Created":    n.CreatedAt.UTC().Format(time.RFC3339Nano),
		"Scope":      n.Scope,
		"Driver":     n.Driver,
		"EnableIPv6": n.EnableIPv6,
		"IPAM": map[string]any{
			"Driver":  "default",
			"Options": map[string]string{},
			"Config": []map[string]any{
				{"Subnet": "172.18.0.0/16", "Gateway": "172.18.0.1"},
			},
		},
		"Internal":   n.Internal,
		"Attachable": n.Attachable,
		"Ingress":    false,
		"ConfigFrom": map[string]any{"Network": ""},
		"ConfigOnly": false,
		"Containers": containers,
		"Options":    options,
		"Labels":     labels,
	}
}

func (s *Server) handleNetworks(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/networks" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleNetworkList(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/networks/")
	switch rest {
	case "create":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleNetworkCreate(w, r)
		return
	case "prune":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleNetworkPrune(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			s.mu.Lock()
			n := s.resolveNetworkLocked(parts[0])
			if n == nil {
				s.mu.Unlock()
				writeError(w, http.StatusNotFound, "network "+parts[0]+" not found")
				return
			}
			cp := cloneNetwork(*n)
			s.mu.Unlock()
			writeJSON(w, http.StatusOK, networkInspect(&cp))
		case http.MethodDelete:
			s.handleNetworkDelete(w, r, parts[0])
		default:
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		}
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "connect":
			s.handleNetworkConnect(w, r, parts[0], true)
		case "disconnect":
			s.handleNetworkConnect(w, r, parts[0], false)
		default:
			writeError(w, http.StatusNotFound, "page not found")
		}
		return
	}
	writeError(w, http.StatusNotFound, "page not found")
}

func (s *Server) handleNetworkList(w http.ResponseWriter, r *http.Request) {
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	out := make([]map[string]any, 0, len(s.networks))
	for _, n := range s.networks {
		if !matchFilters(filters, func(key, value string) bool {
			switch key {
			case "name":
				return strings.Contains(n.Name, value)
			case "id":
				return strings.HasPrefix(n.ID, value)
			case "driver":
				return n.Driver == value
			case "scope":
				return n.Scope == value
			case "label":
				return matchLabelFilter(n.Labels, value)
			case "type":
				return value != "builtin"
			default:
				return false
			}
		}) {
			continue
		}
		out = append(out, networkInspect(n))
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["Name"]) < fmt.Sprint(out[j]["Name"]) })
	writeJSON(w, http.StatusOK, out)
}

type networkCreateRequest struct {
	Name           string            `json:"Name"`
	CheckDuplicate bool              `json:"CheckDuplicate"`
	Driver         string            `json:"Driver"`
	Internal       bool              `json:"Internal"`
	Attachable     bool              `json:"Attachable"`
	EnableIPv6     bool              `json:"EnableIPv6"`
	Labels         map[string]string `json:"Labels"`
	Options        map[string]string `json:"Options"`
}

func (s *Server) handleNetworkCreate(w http.ResponseWriter, r *http.Request) {
	var req networkCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "network name is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.resolveNetworkLocked(name); existing != nil && existing.Name == name {
		writeError(w, http.StatusConflict, "network with name "+name+" already exists")
		return
	}
	driver := req.Driver
	if driver == "" {
		driver = "bridge"
	}
	n := &Network{
		ID:         s.nextHexLocked("network"),
		Name:       name,
		Driver:     driver,
		Scope:      "local",
		Internal:   req.Internal,
		Attachable: req.Attachable,
		EnableIPv6: req.EnableIPv6,
		Labels:     cloneStringMap(req.Labels),
		Options:    cloneStringMap(req.Options),
		Containers: map[string]Endpoint{},
		CreatedAt:  s.now().UTC(),
	}
	s.networks[n.ID] = n
	s.emitLocked(Event{Type: "network", Action: "create", Actor: Actor{ID: n.ID, Attributes: map[string]string{"name": n.Name, "type": n.Driver}}})
	writeJSON(w, http.StatusCreated, map[string]any{"Id": n.ID, "Warning": ""})
}

func (s *Server) handleNetworkDelete(w http.ResponseWriter, r *http.Request, ref string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.resolveNetworkLocked(ref)
	if n == nil {
		writeError(w, http.StatusNotFound, "network "+ref+" not found")
		return
	}
	if len(n.Containers) > 0 {
		writeError(w, http.StatusForbidden, fmt.Sprintf("network %s id %s has active endpoints", n.Name, compactID(n.ID)))
		return
	}
	delete(s.networks, n.ID)
	for _, c := range s.containers {
		filtered := c.Networks[:0]
		for _, name := range c.Networks {
			if name != n.Name {
				filtered = append(filtered, name)
			}
		}
		c.Networks = filtered
	}
	s.emitLocked(Event{Type: "network", Action: "destroy", Actor: Actor{ID: n.ID, Attributes: map[string]string{"name": n.Name, "type": n.Driver}}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleNetworkPrune(w http.ResponseWriter, r *http.Request) {
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := []string{}
	for id, n := range s.networks {
		if len(n.Containers) > 0 {
			continue
		}
		if !matchFilters(filters, func(key, value string) bool {
			switch key {
			case "label":
				return matchLabelFilter(n.Labels, value)
			case "label!=":
				return !matchLabelFilter(n.Labels, value)
			default:
				return false
			}
		}) {
			continue
		}
		delete(s.networks, id)
		s.emitLocked(Event{Type: "network", Action: "destroy", Actor: Actor{ID: id, Attributes: map[string]string{"name": n.Name}}})
		deleted = append(deleted, n.Name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"NetworksDeleted": deleted})
}

type networkConnectRequest struct {
	Container      string `json:"Container"`
	EndpointConfig any    `json:"EndpointConfig"`
	Force          bool   `json:"Force"`
}

func (s *Server) handleNetworkConnect(w http.ResponseWriter, r *http.Request, ref string, connect bool) {
	var req networkConnectRequest
	if r.Body != nil {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
			writeError(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if strings.TrimSpace(req.Container) == "" {
		writeError(w, http.StatusBadRequest, "container is required")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.resolveNetworkLocked(ref)
	if n == nil {
		writeError(w, http.StatusNotFound, "network "+ref+" not found")
		return
	}
	c := s.resolveContainerLocked(req.Container)
	if c == nil {
		writeError(w, http.StatusNotFound, "No such container: "+req.Container)
		return
	}
	if connect {
		if _, exists := n.Containers[c.ID]; exists {
			writeError(w, http.StatusConflict, fmt.Sprintf("endpoint with name %s already exists in network %s", c.Name, n.Name))
			return
		}
		n.Containers[c.ID] = Endpoint{Name: c.Name, IPv4Address: "172.18.0.2"}
		found := false
		for _, name := range c.Networks {
			if name == n.Name {
				found = true
				break
			}
		}
		if !found {
			c.Networks = append(c.Networks, n.Name)
		}
		s.emitLocked(Event{Type: "network", Action: "connect", Actor: Actor{ID: n.ID, Attributes: map[string]string{"container": c.ID, "name": n.Name, "type": n.Driver}}})
		w.WriteHeader(http.StatusOK)
		return
	}
	if _, exists := n.Containers[c.ID]; !exists {
		writeError(w, http.StatusNotFound, fmt.Sprintf("container %s is not connected to network %s", c.ID, n.Name))
		return
	}
	delete(n.Containers, c.ID)
	filtered := c.Networks[:0]
	for _, name := range c.Networks {
		if name != n.Name {
			filtered = append(filtered, name)
		}
	}
	c.Networks = filtered
	s.emitLocked(Event{Type: "network", Action: "disconnect", Actor: Actor{ID: n.ID, Attributes: map[string]string{"container": c.ID, "name": n.Name, "type": n.Driver}}})
	w.WriteHeader(http.StatusOK)
}

// ---------------- volumes ----------------

func volumeInspect(v *Volume) map[string]any {
	labels := v.Labels
	if labels == nil {
		labels = map[string]string{}
	}
	options := v.Options
	if options == nil {
		options = map[string]string{}
	}
	return map[string]any{
		"CreatedAt":  v.CreatedAt.UTC().Format(time.RFC3339Nano),
		"Driver":     v.Driver,
		"Labels":     labels,
		"Mountpoint": v.Mountpoint,
		"Name":       v.Name,
		"Options":    options,
		"Scope":      v.Scope,
	}
}

func (s *Server) handleVolumes(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/volumes" {
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleVolumeList(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/volumes/")
	switch rest {
	case "create":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleVolumeCreate(w, r)
		return
	case "prune":
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		s.handleVolumePrune(w, r)
		return
	}
	if strings.Contains(rest, "/") {
		writeError(w, http.StatusNotFound, "page not found")
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		v, ok := s.volumes[rest]
		if !ok {
			s.mu.Unlock()
			writeError(w, http.StatusNotFound, fmt.Sprintf("get %s: no such volume", rest))
			return
		}
		cp := cloneVolume(*v)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, volumeInspect(&cp))
	case http.MethodDelete:
		s.handleVolumeDelete(w, r, rest)
	default:
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func (s *Server) handleVolumeList(w http.ResponseWriter, r *http.Request) {
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	out := make([]map[string]any, 0, len(s.volumes))
	for _, v := range s.volumes {
		if !matchFilters(filters, func(key, value string) bool {
			switch key {
			case "name":
				return strings.Contains(v.Name, value)
			case "driver":
				return v.Driver == value
			case "label":
				return matchLabelFilter(v.Labels, value)
			case "label!=":
				return !matchLabelFilter(v.Labels, value)
			default:
				return false
			}
		}) {
			continue
		}
		out = append(out, volumeInspect(v))
	}
	s.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["Name"]) < fmt.Sprint(out[j]["Name"]) })
	writeJSON(w, http.StatusOK, map[string]any{"Volumes": out, "Warnings": []string{}})
}

type volumeCreateRequest struct {
	Name       string            `json:"Name"`
	Driver     string            `json:"Driver"`
	DriverOpts map[string]string `json:"DriverOpts"`
	Labels     map[string]string `json:"Labels"`
}

func (s *Server) handleVolumeCreate(w http.ResponseWriter, r *http.Request) {
	var req volumeCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = fmt.Sprintf("volume-%d", s.seq+1)
	}
	if existing, ok := s.volumes[name]; ok {
		writeJSON(w, http.StatusCreated, volumeInspect(existing))
		return
	}
	driver := req.Driver
	if driver == "" {
		driver = "local"
	}
	v := &Volume{
		Name:       name,
		Driver:     driver,
		Mountpoint: "/var/lib/docker/volumes/" + name + "/_data",
		Scope:      "local",
		Labels:     cloneStringMap(req.Labels),
		Options:    cloneStringMap(req.DriverOpts),
		CreatedAt:  s.now().UTC(),
	}
	s.volumes[name] = v
	s.emitLocked(Event{Type: "volume", Action: "create", Actor: Actor{ID: name, Attributes: map[string]string{"driver": driver, "name": name}}})
	writeJSON(w, http.StatusCreated, volumeInspect(v))
}

func (s *Server) volumeInUseLocked(name string) []string {
	var users []string
	for _, c := range s.containers {
		for _, m := range c.Mounts {
			if m.Name == name || m.Source == name {
				users = append(users, c.ID)
				break
			}
		}
	}
	return users
}

func (s *Server) handleVolumeDelete(w http.ResponseWriter, r *http.Request, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.volumes[name]
	if !ok {
		writeError(w, http.StatusNotFound, fmt.Sprintf("get %s: no such volume", name))
		return
	}
	if users := s.volumeInUseLocked(name); len(users) > 0 {
		writeError(w, http.StatusConflict, fmt.Sprintf("remove %s: volume is in use - [%s]", name, strings.Join(users, ", ")))
		return
	}
	delete(s.volumes, v.Name)
	s.emitLocked(Event{Type: "volume", Action: "destroy", Actor: Actor{ID: v.Name, Attributes: map[string]string{"driver": v.Driver, "name": v.Name}}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleVolumePrune(w http.ResponseWriter, r *http.Request) {
	filters, err := parseFilters(r.URL.Query().Get("filters"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	deleted := []string{}
	for name, v := range s.volumes {
		if len(s.volumeInUseLocked(name)) > 0 {
			continue
		}
		if !matchFilters(filters, func(key, value string) bool {
			switch key {
			case "label":
				return matchLabelFilter(v.Labels, value)
			case "label!=":
				return !matchLabelFilter(v.Labels, value)
			default:
				return false
			}
		}) {
			continue
		}
		delete(s.volumes, name)
		s.emitLocked(Event{Type: "volume", Action: "destroy", Actor: Actor{ID: name, Attributes: map[string]string{"name": name}}})
		deleted = append(deleted, name)
	}
	writeJSON(w, http.StatusOK, map[string]any{"VolumesDeleted": deleted, "SpaceReclaimed": 0})
}
