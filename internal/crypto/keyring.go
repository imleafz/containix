package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	keyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	algIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,31}$`)
)

// KeyStatus 是不含材料的密钥摘要，供启动日志与运维核对使用。
type KeyStatus struct {
	ID        string `json:"id"`
	Purpose   string `json:"purpose"`
	Alg       string `json:"alg"`
	State     string `json:"state"`
	CreatedAt string `json:"created_at"`
	NotAfter  string `json:"not_after,omitempty"`
}

// String 返回不含密钥材料的摘要。
func (k Key) String() string {
	return fmt.Sprintf("Key{id:%s purpose:%s alg:%s state:%s created_at:%s not_after:%s}",
		k.ID, k.Purpose, k.Alg, k.State, k.CreatedAt, k.NotAfter)
}

// GoString 实现 fmt.GoStringer，避免 %#v 暴露材料。
func (k Key) GoString() string { return k.String() }

// Status 返回不含材料的密钥状态摘要。
func (k Key) Status() KeyStatus {
	return KeyStatus{ID: k.ID, Purpose: k.Purpose, Alg: k.Alg, State: k.State, CreatedAt: k.CreatedAt, NotAfter: k.NotAfter}
}

// LogValue 实现 slog.LogValuer，日志中不输出 material。
func (k Key) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", k.ID),
		slog.String("purpose", k.Purpose),
		slog.String("alg", k.Alg),
		slog.String("state", k.State),
		slog.String("created_at", k.CreatedAt),
		slog.String("not_after", k.NotAfter),
	)
}

// String 返回不含密钥材料的密钥环摘要。
func (k Keyring) String() string {
	parts := make([]string, 0, len(k.Keys))
	for _, key := range k.Keys {
		parts = append(parts, key.String())
	}
	return fmt.Sprintf("Keyring{version:%d keys:[%s]}", k.Version, strings.Join(parts, " "))
}

// GoString 实现 fmt.GoStringer，避免 %#v 暴露材料。
func (k Keyring) GoString() string { return k.String() }

// LogValue 实现 slog.LogValuer，日志中不输出 material。
func (k Keyring) LogValue() slog.Value {
	keys := make([]any, 0, len(k.Keys))
	for _, key := range k.Keys {
		keys = append(keys, key.LogValue())
	}
	return slog.GroupValue(
		slog.Int("version", k.Version),
		slog.Any("keys", keys),
	)
}

// Clone 返回密钥环的深拷贝。
func (k *Keyring) Clone() *Keyring {
	if k == nil {
		return nil
	}
	out := &Keyring{Version: k.Version, Keys: make([]Key, len(k.Keys))}
	copy(out.Keys, k.Keys)
	return out
}

// compileKeyring 校验密钥环结构与当前 provider 的算法能力，并解出运行时密钥材料。
func compileKeyring(provider Provider, kr *Keyring) (*compiledKeyring, error) {
	if provider == nil {
		return nil, ErrProviderUnavailable
	}
	if kr == nil {
		return nil, ErrKeyringMissing
	}
	if kr.Version != KeyringVersion {
		return nil, keyringInvalid("version must be 1")
	}
	if len(kr.Keys) == 0 || len(kr.Keys) > MaxKeyringKeys {
		return nil, keyringInvalid("keys must contain 1..64 entries")
	}
	registry := providerAlgorithms(provider)
	compiled := &compiledKeyring{
		byID:     make(map[string]*compiledKey, len(kr.Keys)),
		primary:  make(map[string]*compiledKey, 3),
		statuses: make([]KeyStatus, 0, len(kr.Keys)),
	}
	valid := false
	defer func() {
		if !valid {
			clearCompiledKeyringMaterials(compiled)
		}
	}()
	purposeCounts := make(map[string]int, 3)
	primaryCounts := make(map[string]int, 3)
	for i := range kr.Keys {
		raw := kr.Keys[i]
		if len(raw.ID) == 0 || len(raw.ID) > MaxKeyIDBytes || !keyIDPattern.MatchString(raw.ID) {
			return nil, keyringInvalid(fmt.Sprintf("key[%d] id is invalid", i))
		}
		if _, exists := compiled.byID[raw.ID]; exists {
			return nil, keyringInvalid(fmt.Sprintf("duplicate key id %q", raw.ID))
		}
		switch raw.Purpose {
		case PurposeEnvelope, PurposeAuditAnchor, PurposeCursor:
		default:
			return nil, keyringInvalid(fmt.Sprintf("key %q has unknown purpose", raw.ID))
		}
		switch raw.State {
		case KeyStatePrimary, KeyStateSecondary, KeyStateRetired:
		default:
			return nil, keyringInvalid(fmt.Sprintf("key %q has unknown state", raw.ID))
		}
		if len(raw.Alg) == 0 || len(raw.Alg) > MaxAlgIDBytes || !algIDPattern.MatchString(raw.Alg) {
			return nil, keyringInvalid(fmt.Sprintf("key %q has invalid algorithm identifier", raw.ID))
		}
		algMeta, ok := registry[raw.Alg]
		if !ok {
			return nil, fmt.Errorf("%w: key %q", ErrUnsupportedAlgorithm, raw.ID)
		}
		wantCapability := CapabilityHMAC
		if raw.Purpose == PurposeEnvelope {
			wantCapability = CapabilityAEAD
		}
		if algMeta.Capability != wantCapability {
			return nil, fmt.Errorf("%w: key %q does not match purpose %s", ErrUnsupportedAlgorithm, raw.ID, raw.Purpose)
		}
		created, err := parseRFC3339UTC(raw.CreatedAt)
		if err != nil {
			return nil, keyringInvalid(fmt.Sprintf("key %q created_at must be an RFC3339 UTC timestamp", raw.ID))
		}
		hasNotAfter := false
		var notAfter time.Time
		if raw.NotAfter != "" {
			notAfter, err = parseRFC3339UTC(raw.NotAfter)
			if err != nil {
				return nil, keyringInvalid(fmt.Sprintf("key %q not_after must be an RFC3339 UTC timestamp", raw.ID))
			}
			if !notAfter.After(created) {
				return nil, keyringInvalid(fmt.Sprintf("key %q not_after must be later than created_at", raw.ID))
			}
			hasNotAfter = true
		}

		entry := &compiledKey{
			id:          raw.ID,
			purpose:     raw.Purpose,
			alg:         raw.Alg,
			state:       raw.State,
			createdAt:   created,
			hasNotAfter: hasNotAfter,
			notAfter:    notAfter,
		}
		if raw.State == KeyStateRetired {
			if raw.Material != "" {
				return nil, keyringInvalid(fmt.Sprintf("retired key %q must not carry material", raw.ID))
			}
		} else {
			if raw.Material == "" {
				return nil, keyringInvalid(fmt.Sprintf("key %q must carry material", raw.ID))
			}
			mat, err := decodeBase64URLNoPaddingStrict(raw.Material)
			if err != nil {
				return nil, keyringInvalid(fmt.Sprintf("key %q material must be base64url without padding", raw.ID))
			}
			if len(mat) < MinKeyMaterialBytes || len(mat) > MaxKeyMaterialBytes {
				clear(mat)
				return nil, keyringInvalid(fmt.Sprintf("key %q material length is out of range", raw.ID))
			}
			if algMeta.KeyBytes > 0 && len(mat) != algMeta.KeyBytes {
				clear(mat)
				return nil, keyringInvalid(fmt.Sprintf("key %q material length does not match algorithm", raw.ID))
			}
			entry.material = mat
		}
		compiled.byID[entry.id] = entry
		compiled.keys = append(compiled.keys, entry)
		compiled.statuses = append(compiled.statuses, raw.Status())
		purposeCounts[entry.purpose]++
		if entry.state == KeyStatePrimary {
			primaryCounts[entry.purpose]++
			compiled.primary[entry.purpose] = entry
		}
	}
	for _, purpose := range []string{PurposeEnvelope, PurposeAuditAnchor, PurposeCursor} {
		if purposeCounts[purpose] > 0 && primaryCounts[purpose] != 1 {
			return nil, keyringInvalid(fmt.Sprintf("purpose %s must have exactly one primary key", purpose))
		}
	}
	sort.Slice(compiled.statuses, func(i, j int) bool {
		if compiled.statuses[i].Purpose != compiled.statuses[j].Purpose {
			return compiled.statuses[i].Purpose < compiled.statuses[j].Purpose
		}
		return compiled.statuses[i].ID < compiled.statuses[j].ID
	})
	valid = true
	return compiled, nil
}

type compiledKeyring struct {
	byID     map[string]*compiledKey
	primary  map[string]*compiledKey
	keys     []*compiledKey
	statuses []KeyStatus
}

type compiledKey struct {
	id          string
	purpose     string
	alg         string
	state       string
	material    []byte
	createdAt   time.Time
	notAfter    time.Time
	hasNotAfter bool
}

func (k *compiledKey) expired(now time.Time) bool {
	return k.hasNotAfter && !now.Before(k.notAfter)
}

func providerAlgorithms(provider Provider) map[string]Algorithm {
	out := make(map[string]Algorithm)
	for _, alg := range provider.Algorithms() {
		if alg.ID == "" {
			continue
		}
		out[alg.ID] = alg
	}
	return out
}

func keyringInvalid(rule string) error {
	return fmt.Errorf("%w: %s", ErrKeyringInvalid, rule)
}

func parseRFC3339UTC(raw string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, err
	}
	if _, offset := t.Zone(); offset != 0 {
		return time.Time{}, errors.New("not UTC")
	}
	return t.UTC(), nil
}

type keyringFileDoc struct {
	Version *int             `json:"version"`
	Keys    *[]keyringKeyDoc `json:"keys"`
}

type keyringKeyDoc struct {
	ID        *string `json:"id"`
	Purpose   *string `json:"purpose"`
	Alg       *string `json:"alg"`
	State     *string `json:"state"`
	Material  *string `json:"material"`
	CreatedAt *string `json:"created_at"`
	NotAfter  *string `json:"not_after"`
}

// FileKeyringLoader 是 KeyringLoader 的只读文件实现。
type FileKeyringLoader struct {
	provider Provider
}

// NewFileKeyringLoader 构造绑定当前 provider 的只读密钥环加载器。
func NewFileKeyringLoader(provider Provider) *FileKeyringLoader {
	return &FileKeyringLoader{provider: provider}
}

var _ KeyringLoader = (*FileKeyringLoader)(nil)

// LoadKeyring 读取并严格校验 path 指向的只读密钥环文件。
// 错误只包含规则或 key_id，不回显文件内容、材料或配置值。
func (l *FileKeyringLoader) LoadKeyring(path string) (*Keyring, error) {
	if l == nil || l.provider == nil {
		return nil, ErrProviderUnavailable
	}
	if strings.TrimSpace(path) == "" {
		return nil, ErrKeyringMissing
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, keyringInvalid("must be a readable regular file")
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, keyringInvalid("must be a readable regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, MaxKeyringFileBytes+1))
	if err != nil {
		return nil, keyringInvalid("must be a readable regular file")
	}
	if len(data) > MaxKeyringFileBytes {
		return nil, keyringInvalid("must be at most 256 KiB")
	}
	kr, err := decodeKeyringDocument(l.provider, data)
	if err != nil {
		return nil, err
	}
	return kr, nil
}

func decodeKeyringDocument(provider Provider, data []byte) (*Keyring, error) {
	if !utf8.Valid(data) {
		return nil, keyringInvalid("must be valid UTF-8 JSON v1")
	}
	if err := strictJSONObjectCheck(data); err != nil {
		return nil, keyringInvalid("must be strict JSON v1 without unknown, duplicate or null fields")
	}
	var doc keyringFileDoc
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, keyringInvalid("must be strict JSON v1 without unknown, duplicate or null fields")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, keyringInvalid("must not contain trailing content")
	}
	if doc.Version == nil || doc.Keys == nil {
		return nil, keyringInvalid("version and keys are required")
	}
	if *doc.Version != KeyringVersion {
		return nil, keyringInvalid("version must be 1")
	}
	if len(*doc.Keys) == 0 || len(*doc.Keys) > MaxKeyringKeys {
		return nil, keyringInvalid("keys must contain 1..64 entries")
	}
	kr := &Keyring{Version: *doc.Version, Keys: make([]Key, 0, len(*doc.Keys))}
	for i, raw := range *doc.Keys {
		if raw.ID == nil || raw.Purpose == nil || raw.Alg == nil || raw.State == nil || raw.CreatedAt == nil {
			return nil, keyringInvalid(fmt.Sprintf("key[%d] is missing required fields", i))
		}
		if *raw.State == KeyStateRetired {
			// retired 禁止出现 material 字段（包括空字符串与 null；null 已由严格扫描拒绝）。
			if raw.Material != nil {
				return nil, keyringInvalid("retired keys must not carry material")
			}
		} else if raw.Material == nil || *raw.Material == "" {
			return nil, keyringInvalid("primary and secondary keys must carry material")
		}
		if raw.NotAfter != nil {
			if _, err := parseRFC3339UTC(*raw.NotAfter); err != nil {
				return nil, keyringInvalid("not_after must be an RFC3339 UTC timestamp")
			}
		}
		if _, err := parseRFC3339UTC(*raw.CreatedAt); err != nil {
			return nil, keyringInvalid("created_at must be an RFC3339 UTC timestamp")
		}
		key := Key{
			ID:        *raw.ID,
			Purpose:   *raw.Purpose,
			Alg:       *raw.Alg,
			State:     *raw.State,
			CreatedAt: *raw.CreatedAt,
		}
		if raw.Material != nil {
			key.Material = *raw.Material
		}
		if raw.NotAfter != nil {
			key.NotAfter = *raw.NotAfter
		}
		kr.Keys = append(kr.Keys, key)
	}
	compiled, err := compileKeyring(provider, kr)
	if err != nil {
		return nil, err
	}
	clearCompiledKeyringMaterials(compiled)
	return kr, nil
}

// ValidateKeyring 按当前 provider 校验密钥环结构与算法能力。
func ValidateKeyring(provider Provider, kr *Keyring) error {
	compiled, err := compileKeyring(provider, kr)
	if err != nil {
		return err
	}
	clearCompiledKeyringMaterials(compiled)
	return nil
}

func clearCompiledKeyringMaterials(compiled *compiledKeyring) {
	if compiled == nil {
		return
	}
	for _, key := range compiled.keys {
		clear(key.material)
	}
}

func algorithmForPurpose(provider Provider, purpose, alg string) (Algorithm, error) {
	registry := providerAlgorithms(provider)
	meta, ok := registry[alg]
	if !ok {
		return Algorithm{}, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
	}
	want := CapabilityHMAC
	if purpose == PurposeEnvelope {
		want = CapabilityAEAD
	}
	if meta.Capability != want {
		return Algorithm{}, fmt.Errorf("%w", ErrUnsupportedAlgorithm)
	}
	return meta, nil
}

// GenerateKeyringKey 生成新密钥并追加到密钥环副本（不写文件）。若该用途尚无
// primary，则新密钥直接为 primary（初始设置）；否则按两阶段轮换以 secondary
// 加入，需随后分发并调用 ActivateKeyringKey 提升为主用。
func GenerateKeyringKey(kr *Keyring, provider Provider, id, purpose, alg string, now time.Time) (*Keyring, error) {
	if provider == nil {
		return nil, ErrProviderUnavailable
	}
	if kr == nil {
		return nil, ErrKeyringInvalid
	}
	if len(kr.Keys) >= MaxKeyringKeys {
		return nil, keyringInvalid("keys must contain 1..64 entries")
	}
	if len(id) == 0 || len(id) > MaxKeyIDBytes || !keyIDPattern.MatchString(id) {
		return nil, keyringInvalid("id is invalid")
	}
	if len(alg) == 0 || len(alg) > MaxAlgIDBytes || !algIDPattern.MatchString(alg) {
		return nil, keyringInvalid("algorithm identifier is invalid")
	}
	switch purpose {
	case PurposeEnvelope, PurposeAuditAnchor, PurposeCursor:
	default:
		return nil, keyringInvalid("unknown key purpose")
	}
	meta, err := algorithmForPurpose(provider, purpose, alg)
	if err != nil {
		return nil, err
	}
	keyBytes := meta.KeyBytes
	if keyBytes < MinKeyMaterialBytes || keyBytes > MaxKeyMaterialBytes {
		return nil, keyringInvalid("algorithm key length is unsupported")
	}
	material, err := provider.RandomBytes(keyBytes)
	if err != nil {
		clear(material)
		return nil, fmt.Errorf("%w: %v", ErrRandomFailed, err)
	}
	defer clear(material)
	next := kr.Clone()
	for _, k := range next.Keys {
		if k.ID == id {
			return nil, keyringInvalid("duplicate key id")
		}
	}
	state := KeyStateSecondary
	hasPrimary := false
	for _, k := range next.Keys {
		if k.Purpose == purpose && k.State == KeyStatePrimary {
			hasPrimary = true
			break
		}
	}
	if !hasPrimary {
		state = KeyStatePrimary
	}
	next.Keys = append(next.Keys, Key{
		ID:        id,
		Purpose:   purpose,
		Alg:       alg,
		State:     state,
		Material:  base64.RawURLEncoding.EncodeToString(material),
		CreatedAt: now.UTC().Format(time.RFC3339),
	})
	if err := ValidateKeyring(provider, next); err != nil {
		return nil, err
	}
	return next, nil
}

// ActivateKeyringKey 将目标密钥提升为对应用途的 primary，并把原 primary 降为
// secondary（双读单写：先以 secondary 分发，再激活）。操作只作用于副本，不写文件。
func ActivateKeyringKey(kr *Keyring, provider Provider, id string) (*Keyring, error) {
	if provider == nil {
		return nil, ErrProviderUnavailable
	}
	if kr == nil {
		return nil, ErrKeyringInvalid
	}
	next := kr.Clone()
	var target *Key
	for i := range next.Keys {
		if next.Keys[i].ID == id {
			target = &next.Keys[i]
			break
		}
	}
	if target == nil {
		return nil, ErrKeyNotFound
	}
	if target.State == KeyStateRetired {
		return nil, ErrKeyRetired
	}
	if target.State == KeyStatePrimary {
		if err := ValidateKeyring(provider, next); err != nil {
			return nil, err
		}
		return next, nil
	}
	if target.Material == "" {
		return nil, keyringInvalid("secondary key must carry material before activation")
	}
	for i := range next.Keys {
		if next.Keys[i].Purpose == target.Purpose && next.Keys[i].State == KeyStatePrimary && next.Keys[i].ID != id {
			next.Keys[i].State = KeyStateSecondary
		}
	}
	target.State = KeyStatePrimary
	if err := ValidateKeyring(provider, next); err != nil {
		return nil, err
	}
	return next, nil
}

// RetireKeyringKey 将非主用密钥标记为 retired 并移除材料。必须已有新的 primary
// 后才能退役旧密钥；操作只作用于副本，不写文件。
func RetireKeyringKey(kr *Keyring, provider Provider, id string) (*Keyring, error) {
	if provider == nil {
		return nil, ErrProviderUnavailable
	}
	if kr == nil {
		return nil, ErrKeyringInvalid
	}
	next := kr.Clone()
	idx := -1
	for i := range next.Keys {
		if next.Keys[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, ErrKeyNotFound
	}
	if next.Keys[idx].State == KeyStateRetired {
		if err := ValidateKeyring(provider, next); err != nil {
			return nil, err
		}
		return next, nil
	}
	if next.Keys[idx].State == KeyStatePrimary {
		return nil, keyringInvalid("cannot retire the primary key before activating another key")
	}
	next.Keys[idx].State = KeyStateRetired
	next.Keys[idx].Material = ""
	if err := ValidateKeyring(provider, next); err != nil {
		return nil, err
	}
	return next, nil
}
