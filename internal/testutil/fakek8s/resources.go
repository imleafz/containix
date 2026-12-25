package fakek8s

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type resolvedResource struct {
	def       *resourceDef
	namespace string
	name      string
	sub       string
}

func (s *Server) resolveResource(group, version string, parts []string) (resolvedResource, bool) {
	if len(parts) == 0 {
		return resolvedResource{}, false
	}
	var (
		ns, resource string
		rest         []string
	)
	if group == "" {
		if parts[0] == "namespaces" {
			switch {
			case len(parts) == 1:
				return s.clusterRes("", version, "namespaces", "", "")
			case len(parts) == 2:
				return s.clusterRes("", version, "namespaces", parts[1], "")
			case len(parts) == 3 && (parts[2] == "status" || parts[2] == "finalize"):
				return s.clusterRes("", version, "namespaces", parts[1], parts[2])
			default:
				if len(parts) < 3 {
					return resolvedResource{}, false
				}
				ns, resource, rest = parts[1], parts[2], parts[3:]
			}
		} else {
			resource, rest = parts[0], parts[1:]
		}
	} else {
		if parts[0] == "namespaces" {
			if len(parts) < 3 {
				return resolvedResource{}, false
			}
			ns, resource, rest = parts[1], parts[2], parts[3:]
		} else {
			resource, rest = parts[0], parts[1:]
		}
	}
	var name, sub string
	switch len(rest) {
	case 0:
	case 1:
		name = rest[0]
	case 2:
		name, sub = rest[0], rest[1]
	default:
		return resolvedResource{}, false
	}
	if sub != "" && name == "" {
		return resolvedResource{}, false
	}
	def := s.defs.byKey[group+"|"+version+"|"+resource]
	if def == nil {
		return resolvedResource{}, false
	}
	if !def.Namespaced && ns != "" {
		return resolvedResource{}, false
	}
	if def.Namespaced && ns == "" && name != "" {
		return resolvedResource{}, false
	}
	return resolvedResource{def: def, namespace: ns, name: name, sub: sub}, true
}

func (s *Server) clusterRes(group, version, resource, name, sub string) (resolvedResource, bool) {
	def := s.defs.byKey[group+"|"+version+"|"+resource]
	if def == nil {
		return resolvedResource{}, false
	}
	return resolvedResource{def: def, name: name, sub: sub}, true
}

func (s *Server) handleGroupResource(w http.ResponseWriter, r *http.Request, group, version string, parts []string) {
	rr, ok := s.resolveResource(group, version, parts)
	if !ok {
		reviewResourceNotFound(w)
		return
	}
	s.handleResource(w, r, rr)
}

func (s *Server) handleResource(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	def := rr.def
	// 全命名空间集合（/api/v1/pods、/apis/apps/v1/deployments）只允许 list/watch。
	if def.Namespaced && rr.namespace == "" && rr.name == "" && rr.sub == "" {
		if r.Method == http.MethodGet {
			if isWatchRequest(r) {
				s.handleWatch(w, r, rr)
				return
			}
			s.handleList(w, r, rr)
			return
		}
		methodNotAllowed(w)
		return
	}
	switch rr.sub {
	case "status":
		if !def.HasStatus || rr.name == "" {
			reviewResourceNotFound(w)
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.handleGet(w, r, rr)
		case http.MethodPut:
			s.handleUpdateStatus(w, r, rr)
		case http.MethodPatch:
			s.handlePatchStatus(w, r, rr)
		default:
			methodNotAllowed(w)
		}
		return
	case "scale":
		if !def.HasScale || rr.name == "" {
			reviewResourceNotFound(w)
			return
		}
		switch r.Method {
		case http.MethodGet:
			s.handleGetScale(w, r, rr)
		case http.MethodPut:
			s.handlePutScale(w, r, rr, false)
		case http.MethodPatch:
			s.handlePutScale(w, r, rr, true)
		default:
			methodNotAllowed(w)
		}
		return
	case "":
	default:
		reviewResourceNotFound(w)
		return
	}
	if rr.name == "" {
		switch r.Method {
		case http.MethodGet:
			if isWatchRequest(r) {
				s.handleWatch(w, r, rr)
				return
			}
			s.handleList(w, r, rr)
		case http.MethodPost:
			s.handleCreate(w, r, rr)
		case http.MethodDelete:
			s.handleDeleteCollection(w, r, rr)
		default:
			methodNotAllowed(w)
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.handleGet(w, r, rr)
	case http.MethodPut:
		s.handleUpdate(w, r, rr)
	case http.MethodPatch:
		s.handlePatch(w, r, rr)
	case http.MethodDelete:
		s.handleDelete(w, r, rr)
	default:
		methodNotAllowed(w)
	}
}

func isWatchRequest(r *http.Request) bool {
	values, ok := r.URL.Query()["watch"]
	if !ok || len(values) == 0 {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(values[0])) {
	case "", "true", "1", "yes":
		return true
	default:
		return false
	}
}

func queryDryRun(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("dryRun")), "All")
}

func queryBool(q url.Values, key string, def bool) bool {
	values, ok := q[key]
	if !ok || len(values) == 0 || strings.TrimSpace(values[0]) == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(values[0])) {
	case "1", "true", "yes":
		return true
	case "0", "false", "no":
		return false
	default:
		return def
	}
}

// ---------------- selectors ----------------

type selectorSet struct {
	labelText string
	fieldText string
	label     func(map[string]any) bool
	field     func(map[string]any) bool
}

func parseSelectors(q url.Values) (*selectorSet, error) {
	set := &selectorSet{
		labelText: q.Get("labelSelector"),
		fieldText: q.Get("fieldSelector"),
	}
	var err error
	if strings.TrimSpace(set.labelText) != "" {
		set.label, err = parseLabelSelector(set.labelText)
		if err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(set.fieldText) != "" {
		set.field, err = parseFieldSelector(set.fieldText)
		if err != nil {
			return nil, err
		}
	}
	return set, nil
}

func (ss *selectorSet) matches(obj map[string]any) bool {
	if ss == nil {
		return true
	}
	if ss.label != nil && !ss.label(obj) {
		return false
	}
	if ss.field != nil && !ss.field(obj) {
		return false
	}
	return true
}

func splitTopLevel(raw string, sep byte) []string {
	var (
		out   []string
		start int
		depth int
	)
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		case sep:
			if depth == 0 {
				out = append(out, raw[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, raw[start:])
	return out
}

func parseLabelSelector(raw string) (func(map[string]any) bool, error) {
	var preds []func(map[string]any) bool
	for _, part := range splitTopLevel(raw, ',') {
		expr := strings.TrimSpace(part)
		if expr == "" {
			continue
		}
		pred, err := parseLabelExpr(expr)
		if err != nil {
			return nil, err
		}
		preds = append(preds, pred)
	}
	return func(obj map[string]any) bool {
		labels := labelsMap(obj)
		for _, p := range preds {
			if !p(map[string]any{"labels": labels}) {
				return false
			}
		}
		return true
	}, nil
}

func labelsMap(obj map[string]any) map[string]any {
	meta, _ := obj["metadata"].(map[string]any)
	if meta == nil {
		return nil
	}
	labels, _ := meta["labels"].(map[string]any)
	return labels
}

func parseLabelExpr(expr string) (func(map[string]any) bool, error) {
	lower := strings.ToLower(expr)
	for _, op := range []string{" notin ", " in "} {
		if idx := strings.Index(lower, op); idx > 0 {
			key := strings.TrimSpace(expr[:idx])
			rest := strings.TrimSpace(expr[idx+len(op):])
			if !strings.HasPrefix(rest, "(") || !strings.HasSuffix(rest, ")") {
				return nil, fmt.Errorf("invalid label selector expression %q", expr)
			}
			values := parseSelectorValues(rest[1 : len(rest)-1])
			isNotIn := strings.TrimSpace(op) == "notin"
			return func(wrapper map[string]any) bool {
				labels, _ := wrapper["labels"].(map[string]any)
				val, ok := labelValue(labels, key)
				if isNotIn {
					if !ok {
						return true
					}
					for _, v := range values {
						if val == v {
							return false
						}
					}
					return true
				}
				if !ok {
					return false
				}
				for _, v := range values {
					if val == v {
						return true
					}
				}
				return false
			}, nil
		}
	}
	if strings.Contains(expr, "!=") {
		idx := strings.Index(expr, "!=")
		key, val := strings.TrimSpace(expr[:idx]), strings.TrimSpace(expr[idx+2:])
		return func(wrapper map[string]any) bool {
			labels, _ := wrapper["labels"].(map[string]any)
			got, ok := labelValue(labels, key)
			return !ok || got != val
		}, nil
	}
	if strings.Contains(expr, "==") {
		idx := strings.Index(expr, "==")
		key, val := strings.TrimSpace(expr[:idx]), strings.TrimSpace(expr[idx+2:])
		return labelEquality(key, val), nil
	}
	if strings.Contains(expr, "=") {
		idx := strings.Index(expr, "=")
		key, val := strings.TrimSpace(expr[:idx]), strings.TrimSpace(expr[idx+1:])
		return labelEquality(key, val), nil
	}
	if strings.HasPrefix(expr, "!") {
		key := strings.TrimSpace(expr[1:])
		if key == "" {
			return nil, fmt.Errorf("invalid label selector expression %q", expr)
		}
		return func(wrapper map[string]any) bool {
			labels, _ := wrapper["labels"].(map[string]any)
			_, ok := labelValue(labels, key)
			return !ok
		}, nil
	}
	key := strings.TrimSpace(expr)
	if key == "" || strings.ContainsAny(key, " ()") {
		return nil, fmt.Errorf("invalid label selector expression %q", expr)
	}
	return func(wrapper map[string]any) bool {
		labels, _ := wrapper["labels"].(map[string]any)
		_, ok := labelValue(labels, key)
		return ok
	}, nil
}

func labelEquality(key, val string) func(map[string]any) bool {
	return func(wrapper map[string]any) bool {
		labels, _ := wrapper["labels"].(map[string]any)
		got, ok := labelValue(labels, key)
		return ok && got == val
	}
}

func parseSelectorValues(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func labelValue(labels map[string]any, key string) (string, bool) {
	if labels == nil {
		return "", false
	}
	v, ok := labels[key]
	if !ok {
		return "", false
	}
	if s, ok := v.(string); ok {
		return s, true
	}
	return fmt.Sprint(v), true
}

func parseFieldSelector(raw string) (func(map[string]any) bool, error) {
	var preds []func(map[string]any) bool
	for _, part := range splitTopLevel(raw, ',') {
		expr := strings.TrimSpace(part)
		if expr == "" {
			continue
		}
		negate := false
		field, val := "", ""
		if idx := strings.Index(expr, "!="); idx > 0 {
			negate = true
			field = strings.TrimSpace(expr[:idx])
			val = strings.TrimSpace(expr[idx+2:])
		} else if idx := strings.Index(expr, "=="); idx > 0 {
			field = strings.TrimSpace(expr[:idx])
			val = strings.TrimSpace(expr[idx+2:])
		} else if idx := strings.Index(expr, "="); idx > 0 {
			field = strings.TrimSpace(expr[:idx])
			val = strings.TrimSpace(expr[idx+1:])
		} else {
			return nil, fmt.Errorf("invalid field selector expression %q", expr)
		}
		if field == "" {
			return nil, fmt.Errorf("invalid field selector expression %q", expr)
		}
		fieldCopy, valCopy, negCopy := field, val, negate
		preds = append(preds, func(obj map[string]any) bool {
			got := nestedString(obj, strings.Split(fieldCopy, "."))
			if negCopy {
				return got != valCopy
			}
			return got == valCopy
		})
	}
	return func(obj map[string]any) bool {
		for _, p := range preds {
			if !p(obj) {
				return false
			}
		}
		return true
	}, nil
}

func nestedString(obj map[string]any, path []string) string {
	var cur any = obj
	for _, key := range path {
		m, ok := cur.(map[string]any)
		if !ok {
			return ""
		}
		cur, ok = m[key]
		if !ok {
			return ""
		}
	}
	if cur == nil {
		return ""
	}
	switch v := cur.(type) {
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		return fmt.Sprint(v)
	}
}

// ---------------- list / get ----------------

func (s *Server) handleList(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	ss, err := parseSelectors(r.URL.Query())
	if err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	s.mu.Lock()
	rv := s.rv
	items := make([]map[string]any, 0)
	for ref, obj := range s.objects {
		if ref.def != rr.def {
			continue
		}
		if rr.def.Namespaced && rr.namespace != "" && ref.namespace != rr.namespace {
			continue
		}
		if !ss.matches(obj) {
			continue
		}
		items = append(items, cloneMap(obj))
	}
	s.mu.Unlock()
	sort.Slice(items, func(i, j int) bool {
		ni := objectNamespace(items[i]) + "/" + objectName(items[i])
		nj := objectNamespace(items[j]) + "/" + objectName(items[j])
		return ni < nj
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"kind":       rr.def.ListKind,
		"apiVersion": rr.def.apiVersion(),
		"metadata":   map[string]any{"resourceVersion": strconv.FormatInt(rv, 10)},
		"items":      items,
	})
}

func objectName(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	name, _ := meta["name"].(string)
	return name
}

func objectNamespace(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	ns, _ := meta["namespace"].(string)
	return ns
}

func objectResourceVersion(obj map[string]any) string {
	meta, _ := obj["metadata"].(map[string]any)
	rv, _ := meta["resourceVersion"].(string)
	return rv
}

func (s *Server) handleGet(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	s.mu.Lock()
	obj := s.objects[objectRef{def: rr.def, namespace: rr.namespace, name: rr.name}]
	if obj == nil {
		s.mu.Unlock()
		notFound(w, rr.def, rr.name)
		return
	}
	out := cloneMap(obj)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

// ---------------- create / update / delete ----------------

func decodeJSONObject(body []byte) (map[string]any, error) {
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return map[string]any{}, nil
	}
	var out map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, fmt.Errorf("expected JSON object")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing JSON content")
	}
	return out, nil
}

func validateTypeMeta(obj map[string]any, def *resourceDef) error {
	if av, _ := obj["apiVersion"].(string); av != "" && av != def.apiVersion() {
		return fmt.Errorf("the API version in the data (%s) does not match the expected API version (%s)", av, def.apiVersion())
	}
	if kind, _ := obj["kind"].(string); kind != "" && kind != def.Kind {
		return fmt.Errorf("the kind in the data (%s) does not match the expected kind (%s)", kind, def.Kind)
	}
	obj["apiVersion"] = def.apiVersion()
	obj["kind"] = def.Kind
	return nil
}

func (s *Server) handleCreate(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	obj, err := decodeJSONObject(readRequestBody(r))
	if err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", "the body of the request was in an unknown format: "+err.Error())
		return
	}
	if err := validateTypeMeta(obj, rr.def); err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	meta := ensureMap(obj, "metadata")
	name, _ := meta["name"].(string)
	if name == "" {
		if generateName, _ := meta["generateName"].(string); generateName != "" {
			s.mu.Lock()
			name = generateName + s.newSuffixLocked()
			s.mu.Unlock()
			meta["name"] = name
		}
	}
	if name == "" {
		writeStatusError(w, http.StatusUnprocessableEntity, "Invalid", "metadata.name: Required value: name or generateName is required")
		return
	}
	if rr.def.Namespaced {
		if ns, _ := meta["namespace"].(string); ns != "" && ns != rr.namespace {
			writeStatusError(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("the namespace of the provided object does not match the namespace sent on the request (%s != %s)", ns, rr.namespace))
			return
		}
		meta["namespace"] = rr.namespace
	} else {
		delete(meta, "namespace")
	}
	dryRun := queryDryRun(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := objectRef{def: rr.def, namespace: rr.namespace, name: name}
	if _, exists := s.objects[ref]; exists {
		alreadyExists(w, rr.def, name)
		return
	}
	now := s.now().UTC()
	meta["uid"] = s.newUIDLocked()
	meta["creationTimestamp"] = now.Format(time.RFC3339)
	if _, ok := obj["spec"]; ok {
		meta["generation"] = int64(1)
	} else {
		delete(meta, "generation")
	}
	var rv int64
	if dryRun {
		rv = s.rv
		if rv == 0 {
			rv = 1
		}
	} else {
		rv = s.nextRVLocked()
	}
	meta["resourceVersion"] = strconv.FormatInt(rv, 10)
	if dryRun {
		writeJSON(w, http.StatusCreated, cloneMap(obj))
		return
	}
	s.objects[ref] = cloneMap(obj)
	s.emitWatchLocked("ADDED", ref, nil, obj, rv)
	writeJSON(w, http.StatusCreated, cloneMap(obj))
}

func readRequestBody(r *http.Request) []byte {
	if r.Body == nil {
		return nil
	}
	data, _ := io.ReadAll(r.Body)
	return data
}

func normalizeMetaForUpdate(obj, existing map[string]any, rr resolvedResource) error {
	meta := ensureMap(obj, "metadata")
	if name, _ := meta["name"].(string); name != "" && name != rr.name {
		return fmt.Errorf("the name of the object (%s) does not match the name on the URL (%s)", name, rr.name)
	}
	meta["name"] = rr.name
	if rr.def.Namespaced {
		if ns, _ := meta["namespace"].(string); ns != "" && ns != rr.namespace {
			return fmt.Errorf("the namespace of the provided object does not match the namespace sent on the request (%s != %s)", ns, rr.namespace)
		}
		meta["namespace"] = rr.namespace
	} else {
		delete(meta, "namespace")
	}
	existingMeta, _ := existing["metadata"].(map[string]any)
	if uid, ok := existingMeta["uid"]; ok {
		meta["uid"] = uid
	}
	if created, ok := existingMeta["creationTimestamp"]; ok {
		meta["creationTimestamp"] = created
	}
	return nil
}

func checkResourceVersionConflict(bodyRV, existingRV string) bool {
	return bodyRV != "" && bodyRV != existingRV
}

func specChanged(existing, updated map[string]any) bool {
	oldSpec, oldOK := existing["spec"]
	newSpec, newOK := updated["spec"]
	if !oldOK && !newOK {
		return false
	}
	oldJSON, _ := json.Marshal(oldSpec)
	newJSON, _ := json.Marshal(newSpec)
	return string(oldJSON) != string(newJSON)
}

func updateGeneration(meta, existingMeta map[string]any, changed bool) {
	if changed {
		gen := int64(1)
		if existing, ok := numberValue(existingMeta["generation"]); ok && existing >= 1 {
			gen = existing + 1
		}
		meta["generation"] = gen
	} else if gen, ok := existingMeta["generation"]; ok {
		meta["generation"] = gen
	}
}

func numberValue(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case int:
		return int64(n), true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	default:
		return 0, false
	}
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	obj, err := decodeJSONObject(readRequestBody(r))
	if err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", "the body of the request was in an unknown format: "+err.Error())
		return
	}
	if err := validateTypeMeta(obj, rr.def); err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	dryRun := queryDryRun(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := objectRef{def: rr.def, namespace: rr.namespace, name: rr.name}
	existing := s.objects[ref]
	if existing == nil {
		notFound(w, rr.def, rr.name)
		return
	}
	if err := normalizeMetaForUpdate(obj, existing, rr); err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	meta := ensureMap(obj, "metadata")
	if checkResourceVersionConflict(stringField(meta, "resourceVersion"), objectResourceVersion(existing)) {
		conflictError(w, rr.def, rr.name)
		return
	}
	existingMeta, _ := existing["metadata"].(map[string]any)
	if rr.def.HasStatus {
		if status, ok := existing["status"]; ok {
			obj["status"] = cloneValue(status)
		} else {
			delete(obj, "status")
		}
	}
	updateGeneration(meta, existingMeta, specChanged(existing, obj))
	var rv int64
	if dryRun {
		rv = s.rv
		if rv == 0 {
			rv = 1
		}
	} else {
		rv = s.nextRVLocked()
	}
	meta["resourceVersion"] = strconv.FormatInt(rv, 10)
	if dryRun {
		writeJSON(w, http.StatusOK, cloneMap(obj))
		return
	}
	s.objects[ref] = cloneMap(obj)
	s.emitWatchLocked("MODIFIED", ref, existing, obj, rv)
	writeJSON(w, http.StatusOK, cloneMap(obj))
}

func stringField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

func (s *Server) handleUpdateStatus(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	body, err := decodeJSONObject(readRequestBody(r))
	if err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", "the body of the request was in an unknown format: "+err.Error())
		return
	}
	if err := validateTypeMeta(body, rr.def); err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	dryRun := queryDryRun(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := objectRef{def: rr.def, namespace: rr.namespace, name: rr.name}
	existing := s.objects[ref]
	if existing == nil {
		notFound(w, rr.def, rr.name)
		return
	}
	bodyMeta := ensureMap(body, "metadata")
	if checkResourceVersionConflict(stringField(bodyMeta, "resourceVersion"), objectResourceVersion(existing)) {
		conflictError(w, rr.def, rr.name)
		return
	}
	updated := cloneMap(existing)
	if status, ok := body["status"]; ok {
		updated["status"] = cloneValue(status)
	} else {
		delete(updated, "status")
	}
	meta := ensureMap(updated, "metadata")
	var rv int64
	if dryRun {
		rv = s.rv
		if rv == 0 {
			rv = 1
		}
	} else {
		rv = s.nextRVLocked()
	}
	meta["resourceVersion"] = strconv.FormatInt(rv, 10)
	if !dryRun {
		s.objects[ref] = cloneMap(updated)
		s.emitWatchLocked("MODIFIED", ref, existing, updated, rv)
	}
	writeJSON(w, http.StatusOK, cloneMap(updated))
}

func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	dryRun := queryDryRun(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := objectRef{def: rr.def, namespace: rr.namespace, name: rr.name}
	existing := s.objects[ref]
	if existing == nil {
		notFound(w, rr.def, rr.name)
		return
	}
	out := cloneMap(existing)
	if dryRun {
		writeJSON(w, http.StatusOK, out)
		return
	}
	delete(s.objects, ref)
	rv := s.nextRVLocked()
	s.emitWatchLocked("DELETED", ref, existing, existing, rv)
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleDeleteCollection(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	ss, err := parseSelectors(r.URL.Query())
	if err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	dryRun := queryDryRun(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	type pair struct {
		ref objectRef
		obj map[string]any
	}
	var targets []pair
	for ref, obj := range s.objects {
		if ref.def != rr.def {
			continue
		}
		if rr.def.Namespaced && rr.namespace != "" && ref.namespace != rr.namespace {
			continue
		}
		if !ss.matches(obj) {
			continue
		}
		targets = append(targets, pair{ref: ref, obj: obj})
	}
	sort.Slice(targets, func(i, j int) bool {
		return targets[i].ref.namespace+"/"+targets[i].ref.name < targets[j].ref.namespace+"/"+targets[j].ref.name
	})
	if !dryRun {
		for _, t := range targets {
			delete(s.objects, t.ref)
			rv := s.nextRVLocked()
			s.emitWatchLocked("DELETED", t.ref, t.obj, t.obj, rv)
		}
	}
	writeSuccessStatus(w)
}

// ---------------- patch ----------------

type jsonPatchOp struct {
	Op    string `json:"op"`
	Path  string `json:"path"`
	From  string `json:"from"`
	Value any    `json:"value"`
}

func mediaTypeOnly(r *http.Request) string {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return ct
	}
	return mediaType
}

func (s *Server) handlePatch(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	s.patchObject(w, r, rr, false)
}

func (s *Server) handlePatchStatus(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	s.patchObject(w, r, rr, true)
}

func (s *Server) patchObject(w http.ResponseWriter, r *http.Request, rr resolvedResource, statusOnly bool) {
	body := readRequestBody(r)
	mediaType := mediaTypeOnly(r)
	apply := func(target map[string]any) (map[string]any, error) {
		switch mediaType {
		case "application/json-patch+json":
			var ops []jsonPatchOp
			if err := json.Unmarshal(body, &ops); err != nil {
				return nil, fmt.Errorf("invalid JSON patch: %v", err)
			}
			current := any(cloneMap(target))
			for _, op := range ops {
				next, err := applyJSONPatchOp(current, op)
				if err != nil {
					return nil, err
				}
				current = next
			}
			obj, ok := current.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("JSON patch must keep object root")
			}
			return obj, nil
		case "application/merge-patch+json", "application/strategic-merge-patch+json", "application/merge-patch+json; charset=utf-8", "":
			patch, err := decodeJSONObject(body)
			if err != nil {
				return nil, fmt.Errorf("invalid merge patch: %v", err)
			}
			return mergePatchObject(target, patch), nil
		default:
			return nil, fmt.Errorf("unsupported patch content type %q", mediaType)
		}
	}
	dryRun := queryDryRun(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := objectRef{def: rr.def, namespace: rr.namespace, name: rr.name}
	existing := s.objects[ref]
	if existing == nil {
		notFound(w, rr.def, rr.name)
		return
	}
	patched, err := apply(existing)
	if err != nil {
		status := http.StatusUnprocessableEntity
		reason := "Invalid"
		if strings.HasPrefix(err.Error(), "unsupported patch content type") {
			status = http.StatusUnsupportedMediaType
			reason = "UnsupportedMediaType"
		}
		writeStatusError(w, status, reason, err.Error())
		return
	}
	meta := ensureMap(patched, "metadata")
	if checkResourceVersionConflict(stringField(meta, "resourceVersion"), objectResourceVersion(existing)) {
		conflictError(w, rr.def, rr.name)
		return
	}
	if err := validateTypeMeta(patched, rr.def); err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	if err := normalizeMetaForUpdate(patched, existing, rr); err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	existingMeta, _ := existing["metadata"].(map[string]any)
	if statusOnly {
		// status 子资源 patch 只接受 status 变化：其余字段保持 existing。
		newStatus, hasNew := patched["status"]
		rest := cloneMap(existing)
		if hasNew {
			rest["status"] = cloneValue(newStatus)
		} else {
			delete(rest, "status")
		}
		patched = rest
		meta = ensureMap(patched, "metadata")
	} else if rr.def.HasStatus {
		if status, ok := existing["status"]; ok {
			patched["status"] = cloneValue(status)
		} else {
			delete(patched, "status")
		}
	}
	updateGeneration(meta, existingMeta, specChanged(existing, patched))
	var rv int64
	if dryRun {
		rv = s.rv
		if rv == 0 {
			rv = 1
		}
	} else {
		rv = s.nextRVLocked()
	}
	meta["resourceVersion"] = strconv.FormatInt(rv, 10)
	if !dryRun {
		s.objects[ref] = cloneMap(patched)
		s.emitWatchLocked("MODIFIED", ref, existing, patched, rv)
	}
	writeJSON(w, http.StatusOK, cloneMap(patched))
}

func mergePatchObject(target, patch map[string]any) map[string]any {
	out := cloneMap(target)
	if out == nil {
		out = map[string]any{}
	}
	for k, v := range patch {
		if v == nil {
			delete(out, k)
			continue
		}
		if pm, ok := v.(map[string]any); ok {
			if tm, ok := out[k].(map[string]any); ok {
				out[k] = mergePatchObject(tm, pm)
				continue
			}
			out[k] = mergePatchObject(map[string]any{}, pm)
			continue
		}
		out[k] = cloneValue(v)
	}
	return out
}

func applyJSONPatchOp(doc any, op jsonPatchOp) (any, error) {
	tokens, err := parseJSONPointer(op.Path)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		if op.Op == "replace" || op.Op == "add" {
			replacement, ok := op.Value.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("root replacement must be object")
			}
			return cloneMap(replacement), nil
		}
		return nil, fmt.Errorf("unsupported root op %q", op.Op)
	}
	switch op.Op {
	case "add", "replace":
		next, err := setAtPath(doc, tokens, cloneValue(op.Value), op.Op)
		if err != nil {
			return nil, err
		}
		return next, nil
	case "remove":
		next, err := removeAtPath(doc, tokens)
		if err != nil {
			return nil, err
		}
		return next, nil
	case "test":
		got, ok := getAtPath(doc, tokens)
		if !ok {
			return nil, fmt.Errorf("test path %q missing", op.Path)
		}
		gotJSON, _ := json.Marshal(got)
		wantJSON, _ := json.Marshal(op.Value)
		if string(gotJSON) != string(wantJSON) {
			return nil, fmt.Errorf("test operation failed at %q", op.Path)
		}
		return doc, nil
	default:
		return nil, fmt.Errorf("unsupported JSON patch op %q", op.Op)
	}
}

func parseJSONPointer(path string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("invalid JSON pointer %q", path)
	}
	parts := strings.Split(path[1:], "/")
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(strings.ReplaceAll(p, "~1", "/"), "~0", "~")
	}
	return parts, nil
}

func getAtPath(doc any, tokens []string) (any, bool) {
	cur := doc
	for _, tok := range tokens {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[tok]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			idx, err := strconv.Atoi(tok)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, false
			}
			cur = node[idx]
		default:
			return nil, false
		}
	}
	return cur, true
}

// setAtPath 实现 RFC 6902 add/replace 的目标写入：
//   - 对象：add 可新增或覆盖键；replace 要求键已存在；
//   - 数组：add 在 [0,len] 位置插入并后移（"-" 追加）；replace 只替换 [0,len-1] 已有元素；
//   - 非叶路径的父容器必须已存在（遵循 RFC 6902 父位置必须存在的约束）。
func setAtPath(doc any, tokens []string, value any, mode string) (any, error) {
	if len(tokens) == 1 {
		tok := tokens[0]
		switch node := doc.(type) {
		case map[string]any:
			if mode == "replace" {
				if _, exists := node[tok]; !exists {
					return nil, fmt.Errorf("replace path %q missing", tok)
				}
			}
			node[tok] = value
			return node, nil
		case []any:
			if mode == "add" {
				if tok == "-" {
					out := make([]any, 0, len(node)+1)
					out = append(out, node...)
					out = append(out, value)
					return out, nil
				}
				idx, err := strconv.Atoi(tok)
				if err != nil || idx < 0 || idx > len(node) {
					return nil, fmt.Errorf("array index %q out of range", tok)
				}
				out := make([]any, 0, len(node)+1)
				out = append(out, node[:idx]...)
				out = append(out, value)
				out = append(out, node[idx:]...)
				return out, nil
			}
			idx, err := strconv.Atoi(tok)
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, fmt.Errorf("array index %q out of range", tok)
			}
			node[idx] = value
			return node, nil
		default:
			return nil, fmt.Errorf("cannot set path %q", tok)
		}
	}
	head := tokens[0]
	rest := tokens[1:]
	switch node := doc.(type) {
	case map[string]any:
		child, ok := node[head]
		if !ok {
			return nil, fmt.Errorf("path %q missing", head)
		}
		updated, err := setAtPath(child, rest, value, mode)
		if err != nil {
			return nil, err
		}
		node[head] = updated
		return node, nil
	case []any:
		idx, err := strconv.Atoi(head)
		if err != nil || idx < 0 || idx >= len(node) {
			return nil, fmt.Errorf("array index %q out of range", head)
		}
		updated, err := setAtPath(node[idx], rest, value, mode)
		if err != nil {
			return nil, err
		}
		node[idx] = updated
		return node, nil
	default:
		return nil, fmt.Errorf("cannot traverse %q", head)
	}
}

func removeAtPath(doc any, tokens []string) (any, error) {
	if len(tokens) == 1 {
		switch node := doc.(type) {
		case map[string]any:
			if _, ok := node[tokens[0]]; !ok {
				return nil, fmt.Errorf("remove path %q missing", tokens[0])
			}
			delete(node, tokens[0])
			return node, nil
		case []any:
			idx, err := strconv.Atoi(tokens[0])
			if err != nil || idx < 0 || idx >= len(node) {
				return nil, fmt.Errorf("array index %q out of range", tokens[0])
			}
			return append(node[:idx], node[idx+1:]...), nil
		default:
			return nil, fmt.Errorf("cannot remove %q", tokens[0])
		}
	}
	head := tokens[0]
	rest := tokens[1:]
	switch node := doc.(type) {
	case map[string]any:
		child, ok := node[head]
		if !ok {
			return nil, fmt.Errorf("path %q missing", head)
		}
		updated, err := removeAtPath(child, rest)
		if err != nil {
			return nil, err
		}
		node[head] = updated
		return node, nil
	case []any:
		idx, err := strconv.Atoi(head)
		if err != nil || idx < 0 || idx >= len(node) {
			return nil, fmt.Errorf("array index %q out of range", head)
		}
		updated, err := removeAtPath(node[idx], rest)
		if err != nil {
			return nil, err
		}
		node[idx] = updated
		return node, nil
	default:
		return nil, fmt.Errorf("cannot traverse %q", head)
	}
}

// ---------------- scale subresource ----------------

func scaleReplicas(obj map[string]any) int64 {
	if spec, ok := obj["spec"].(map[string]any); ok {
		if n, ok := numberValue(spec["replicas"]); ok {
			return n
		}
	}
	return 1
}

func scaleObject(obj map[string]any) map[string]any {
	meta, _ := obj["metadata"].(map[string]any)
	scaleMeta := map[string]any{
		"name":              meta["name"],
		"namespace":         meta["namespace"],
		"uid":               meta["uid"],
		"resourceVersion":   meta["resourceVersion"],
		"creationTimestamp": meta["creationTimestamp"],
	}
	if _, ok := scaleMeta["namespace"]; !ok || scaleMeta["namespace"] == "" {
		delete(scaleMeta, "namespace")
	}
	replicas := scaleReplicas(obj)
	status := map[string]any{"replicas": replicas}
	if origStatus, ok := obj["status"].(map[string]any); ok {
		if ready, ok := numberValue(origStatus["readyReplicas"]); ok {
			status["readyReplicas"] = ready
		}
	}
	return map[string]any{
		"kind":       "Scale",
		"apiVersion": "autoscaling/v1",
		"metadata":   scaleMeta,
		"spec":       map[string]any{"replicas": replicas},
		"status":     status,
	}
}

func (s *Server) handleGetScale(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	s.mu.Lock()
	obj := s.objects[objectRef{def: rr.def, namespace: rr.namespace, name: rr.name}]
	if obj == nil {
		s.mu.Unlock()
		notFound(w, rr.def, rr.name)
		return
	}
	scale := scaleObject(obj)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, scale)
}

func scaleResourceVersion(scale map[string]any) string {
	meta, _ := scale["metadata"].(map[string]any)
	rv, _ := meta["resourceVersion"].(string)
	return rv
}

func (s *Server) handlePutScale(w http.ResponseWriter, r *http.Request, rr resolvedResource, isPatch bool) {
	body := readRequestBody(r)
	dryRun := queryDryRun(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	ref := objectRef{def: rr.def, namespace: rr.namespace, name: rr.name}
	existing := s.objects[ref]
	if existing == nil {
		notFound(w, rr.def, rr.name)
		return
	}
	currentScale := scaleObject(existing)
	var (
		updatedScale map[string]any
		requestedRV  string
	)
	if isPatch {
		mediaType := mediaTypeOnly(r)
		switch mediaType {
		case "application/json-patch+json":
			var ops []jsonPatchOp
			if err := json.Unmarshal(body, &ops); err != nil {
				writeStatusError(w, http.StatusUnprocessableEntity, "Invalid", "invalid JSON patch: "+err.Error())
				return
			}
			var cur any = currentScale
			for _, op := range ops {
				next, err := applyJSONPatchOp(cur, op)
				if err != nil {
					writeStatusError(w, http.StatusUnprocessableEntity, "Invalid", err.Error())
					return
				}
				cur = next
			}
			if obj, ok := cur.(map[string]any); ok {
				updatedScale = obj
			}
		default:
			patch, err := decodeJSONObject(body)
			if err != nil {
				writeStatusError(w, http.StatusBadRequest, "BadRequest", "invalid merge patch")
				return
			}
			updatedScale = mergePatchObject(currentScale, patch)
		}
		if updatedScale != nil {
			requestedRV = scaleResourceVersion(updatedScale)
		}
	} else {
		parsed, err := decodeJSONObject(body)
		if err != nil {
			writeStatusError(w, http.StatusBadRequest, "BadRequest", "invalid Scale body")
			return
		}
		if meta, ok := parsed["metadata"].(map[string]any); ok {
			requestedRV, _ = meta["resourceVersion"].(string)
		}
		updatedScale = currentScale
		if spec, ok := parsed["spec"].(map[string]any); ok {
			if _, ok := spec["replicas"]; ok {
				updatedScale["spec"] = cloneValue(spec)
			}
		}
	}
	if updatedScale == nil {
		writeStatusError(w, http.StatusUnprocessableEntity, "Invalid", "invalid Scale object")
		return
	}
	if requestedRV != "" && requestedRV != objectResourceVersion(existing) {
		conflictError(w, rr.def, rr.name)
		return
	}
	replicas := scaleReplicas(existing)
	if spec, ok := updatedScale["spec"].(map[string]any); ok {
		if raw, exists := spec["replicas"]; exists {
			n, ok := numberValue(raw)
			if !ok {
				writeStatusError(w, http.StatusUnprocessableEntity, "Invalid", "spec.replicas must be an integer")
				return
			}
			replicas = n
		}
	}
	updated := cloneMap(existing)
	spec := ensureMap(updated, "spec")
	spec["replicas"] = replicas
	if dryRun {
		// dryRun=All：只返回预览，不写对象、不递增 resourceVersion、不发 watch 事件。
		writeJSON(w, http.StatusOK, scaleObject(updated))
		return
	}
	meta := ensureMap(updated, "metadata")
	existingMeta, _ := existing["metadata"].(map[string]any)
	updateGeneration(meta, existingMeta, scaleReplicas(existing) != replicas)
	rv := s.nextRVLocked()
	meta["resourceVersion"] = strconv.FormatInt(rv, 10)
	s.objects[ref] = cloneMap(updated)
	s.emitWatchLocked("MODIFIED", ref, existing, updated, rv)
	writeJSON(w, http.StatusOK, scaleObject(updated))
}

// ---------------- watch ----------------

func (s *Server) handleWatch(w http.ResponseWriter, r *http.Request, rr resolvedResource) {
	q := r.URL.Query()
	ss, err := parseSelectors(q)
	if err != nil {
		writeStatusError(w, http.StatusBadRequest, "BadRequest", err.Error())
		return
	}
	rawRV := strings.TrimSpace(q.Get("resourceVersion"))
	s.mu.Lock()
	currentRV := s.rv
	startRV := currentRV
	initialSnapshot := false
	switch rawRV {
	case "":
		// 从当前头开始，仅接收后续事件。
	case "0":
		initialSnapshot = true
	default:
		parsed, err := strconv.ParseInt(rawRV, 10, 64)
		if err != nil || parsed < 0 {
			s.mu.Unlock()
			writeStatusError(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("invalid resourceVersion %q", rawRV))
			return
		}
		if parsed > currentRV {
			s.mu.Unlock()
			// 与真实 apiserver storage.NewTooLargeResourceVersionError 一致：
			// HTTP 504 + Reason=Timeout + details.causes(ResourceVersionTooLarge)。
			writeJSON(w, http.StatusGatewayTimeout, map[string]any{
				"kind":       "Status",
				"apiVersion": "v1",
				"metadata":   map[string]any{},
				"status":     "Failure",
				"message":    fmt.Sprintf("Too large resource version: %d, current: %d", parsed, currentRV),
				"reason":     "Timeout",
				"details": map[string]any{
					"causes": []map[string]any{
						{"reason": "ResourceVersionTooLarge", "message": "Too large resource version"},
					},
				},
				"code": http.StatusGatewayTimeout,
			})
			return
		}
		startRV = parsed
	}
	timeout := 300 * time.Second
	if raw := strings.TrimSpace(q.Get("timeoutSeconds")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 {
			s.mu.Unlock()
			writeStatusError(w, http.StatusBadRequest, "BadRequest", fmt.Sprintf("invalid timeoutSeconds %q", raw))
			return
		}
		if n > 0 {
			timeout = time.Duration(n) * time.Second
		} else {
			timeout = 0
		}
	}
	allowBookmarks := queryBool(q, "allowWatchBookmarks", false)
	if s.closed {
		s.mu.Unlock()
		writeStatusError(w, http.StatusServiceUnavailable, "ServiceUnavailable", "apiserver is shutting down")
		return
	}
	w0 := &watcher{
		def:           rr.def,
		namespace:     rr.namespace,
		labelSelector: ss.labelText,
		fieldSelector: ss.fieldText,
		label:         ss.label,
		field:         ss.field,
		ch:            make(chan watchRecord, 256),
		done:          make(chan struct{}),
	}
	inScope := func(ref objectRef) bool {
		if ref.def != rr.def {
			return false
		}
		if rr.def.Namespaced && rr.namespace != "" && ref.namespace != rr.namespace {
			return false
		}
		return true
	}
	selectorsEnabled := ss.label != nil || ss.field != nil
	if selectorsEnabled {
		w0.matched = map[objectRef]map[string]any{}
	}
	var replay []watchRecord
	switch {
	case rawRV != "" && rawRV != "0":
		// 指定 resourceVersion 回放：无选择器直接过滤历史；带选择器时先反推
		// startRV 时刻的对象状态（以当前对象为基础倒放 startRV 之后的历史），
		// 再按时间顺序走与 live 相同的 selectorTransitions，合成 ADDED/DELETED/MODIFIED。
		if selectorsEnabled {
			stateAtStart := map[objectRef]map[string]any{}
			for ref, obj := range s.objects {
				if inScope(ref) {
					stateAtStart[ref] = cloneMap(obj)
				}
			}
			for i := len(s.history) - 1; i >= 0; i-- {
				rec := s.history[i]
				if rec.rv <= startRV {
					break
				}
				if !inScope(rec.ref) {
					continue
				}
				switch rec.typ {
				case "ADDED":
					delete(stateAtStart, rec.ref)
				case "MODIFIED":
					if rec.oldObject != nil {
						stateAtStart[rec.ref] = cloneMap(rec.oldObject)
					} else {
						delete(stateAtStart, rec.ref)
					}
				case "DELETED":
					stateAtStart[rec.ref] = cloneMap(rec.object)
				}
			}
			// Seed 不产生历史事件；以对象自身 resourceVersion 过滤 startRV 之后才出现的
			// 状态，避免把运行期 Seed 的对象误认为在 startRV 已存在/已匹配（其回放不补发
			// Seed 的 ADDED，随后 API 变更会按新匹配合成 ADDED 而非错误的 MODIFIED）。
			for ref, obj := range stateAtStart {
				if rv, err := strconv.ParseInt(objectResourceVersion(obj), 10, 64); err == nil && rv > startRV {
					delete(stateAtStart, ref)
				}
			}
			for ref, obj := range stateAtStart {
				if ss.matches(obj) {
					w0.matched[ref] = cloneMap(obj)
				}
			}
			for _, rec := range s.history {
				if rec.rv <= startRV || !inScope(rec.ref) {
					continue
				}
				replay = append(replay, selectorTransitions(w0, rec)...)
			}
		} else {
			for _, rec := range s.history {
				if rec.rv > startRV && inScope(rec.ref) {
					replay = append(replay, rec)
				}
			}
		}
	case selectorsEnabled:
		// 从当前头开始（或 resourceVersion=0 快照）：记录当前匹配选择器的对象，
		// 供后续 live transition（不再匹配合成 DELETED、重新匹配发 ADDED）使用。
		for ref, obj := range s.objects {
			if inScope(ref) && ss.matches(obj) {
				w0.matched[ref] = cloneMap(obj)
			}
		}
	}
	var snapshot []map[string]any
	if initialSnapshot {
		for ref, obj := range s.objects {
			if !inScope(ref) || !ss.matches(obj) {
				continue
			}
			snapshot = append(snapshot, cloneMap(obj))
		}
		sort.Slice(snapshot, func(i, j int) bool {
			return objectNamespace(snapshot[i])+"/"+objectName(snapshot[i]) < objectNamespace(snapshot[j])+"/"+objectName(snapshot[j])
		})
	}
	s.watchers[w0] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.watchers, w0)
		s.mu.Unlock()
	}()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	flush := func() {
		if flusher != nil {
			flusher.Flush()
		}
	}
	flush()
	enc := json.NewEncoder(w)
	send := func(typ string, obj map[string]any) bool {
		if err := enc.Encode(WatchEvent{Type: typ, Object: obj}); err != nil {
			return false
		}
		flush()
		return true
	}
	for _, obj := range snapshot {
		if !send("ADDED", obj) {
			return
		}
	}
	for _, rec := range replay {
		if !send(rec.typ, cloneMap(rec.object)) {
			return
		}
	}
	var timeoutC <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timeoutC = timer.C
	}
	for {
		select {
		case rec := <-w0.ch:
			if rec.rv <= startRV {
				continue
			}
			if !send(rec.typ, cloneMap(rec.object)) {
				return
			}
		case <-w0.done:
			return
		case <-s.closeCh:
			return
		case <-r.Context().Done():
			return
		case <-timeoutC:
			if allowBookmarks {
				bookmark := map[string]any{
					"kind":       rr.def.Kind,
					"apiVersion": rr.def.apiVersion(),
					"metadata":   map[string]any{"resourceVersion": strconv.FormatInt(s.currentRV(), 10)},
				}
				_ = send("BOOKMARK", bookmark)
			}
			return
		}
	}
}

func (w *watcher) inNamespace(ref objectRef) bool {
	if !w.def.Namespaced {
		return true
	}
	return w.namespace == "" || ref.namespace == w.namespace
}

func (w *watcher) hasSelectors() bool {
	return w.label != nil || w.field != nil
}

func (w *watcher) selectorMatches(obj map[string]any) bool {
	if w.label != nil && !w.label(obj) {
		return false
	}
	if w.field != nil && !w.field(obj) {
		return false
	}
	return true
}

func (s *Server) currentRV() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rv
}

func sendToWatcher(w *watcher, rec watchRecord) {
	select {
	case w.ch <- rec:
	default:
		// 缓冲满时丢弃：调用方可按 resourceVersion 重连补拉历史。
	}
}

// selectorTransitions 用一条历史/实时记录更新 watcher 的选择器匹配状态，
// 返回实际应发送的 watch 事件（不再匹配时合成 DELETED，重新匹配时合成 ADDED）。
func selectorTransitions(w *watcher, rec watchRecord) []watchRecord {
	if w.matched == nil {
		w.matched = map[objectRef]map[string]any{}
	}
	switch rec.typ {
	case "ADDED", "MODIFIED":
		if w.selectorMatches(rec.object) {
			_, wasMatched := w.matched[rec.ref]
			w.matched[rec.ref] = cloneMap(rec.object)
			if !wasMatched {
				return []watchRecord{{rv: rec.rv, ref: rec.ref, typ: "ADDED", object: cloneMap(rec.object)}}
			}
			return []watchRecord{rec}
		}
		if prev, ok := w.matched[rec.ref]; ok {
			delete(w.matched, rec.ref)
			return []watchRecord{{rv: rec.rv, ref: rec.ref, typ: "DELETED", object: cloneMap(prev)}}
		}
		return nil
	case "DELETED":
		if _, ok := w.matched[rec.ref]; ok {
			delete(w.matched, rec.ref)
			return []watchRecord{rec}
		}
		if w.selectorMatches(rec.object) {
			return []watchRecord{rec}
		}
		return nil
	default:
		if w.selectorMatches(rec.object) {
			return []watchRecord{rec}
		}
		return nil
	}
}

func (s *Server) emitWatchLocked(typ string, ref objectRef, oldObj, obj map[string]any, rv int64) {
	rec := watchRecord{rv: rv, ref: ref, typ: typ, object: cloneMap(obj)}
	if oldObj != nil {
		rec.oldObject = cloneMap(oldObj)
	}
	s.history = append(s.history, rec)
	for w := range s.watchers {
		if w.def != ref.def || !w.inNamespace(ref) {
			continue
		}
		if !w.hasSelectors() {
			sendToWatcher(w, rec)
			continue
		}
		for _, out := range selectorTransitions(w, rec) {
			sendToWatcher(w, out)
		}
	}
}
