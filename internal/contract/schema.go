package contract

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
)

// Schema 是 JSON Schema Draft 2020-12 / OpenAPI 3.2 Schema Object 的最小表示。
// map 的键由 encoding/json 按字典序输出，保证生成物字节确定性。
type Schema map[string]any

// ObjectSchema 构造对象 Schema；required 会排序后写入，properties 为确定性映射。
func ObjectSchema(required []string, props map[string]Schema) Schema {
	properties := make(map[string]any, len(props))
	for name, prop := range props {
		properties[name] = prop
	}
	s := Schema{"type": "object", "properties": properties}
	if len(required) > 0 {
		req := append([]string(nil), required...)
		sort.Strings(req)
		s["required"] = req
	}
	return s
}

// Ref 返回文档内组件引用（禁止外部文件/网络引用）。
func Ref(component string) Schema {
	return Schema{"$ref": "#/components/schemas/" + component}
}

// ArraySchema 构造数组 Schema。
func ArraySchema(items Schema) Schema {
	return Schema{"type": "array", "items": items}
}

// EnumSchema 构造字符串枚举 Schema。
func EnumSchema(values []string) Schema {
	out := make([]any, len(values))
	for i, v := range values {
		out[i] = v
	}
	return Schema{"type": "string", "enum": out}
}

// NullableStringSchema 返回 OAS 3.2 风格可空字符串（不使用 OAS 3.0 nullable）。
func NullableStringSchema() Schema {
	return Schema{"type": []string{"string", "null"}}
}

// Constraint 描述 DTO 字段的显式约束（反射类型之外的契约元数据）。
type Constraint struct {
	Type      string // 数组元素类型（Items 使用）
	Required  bool
	Minimum   *float64
	Maximum   *float64
	MinLength *int
	MaxLength *int
	Pattern   string
	Format    string
	Enum      []string
	Nullable  bool
	Items     *Constraint // 数组元素约束
}

// DTOField 是注册 DTO 的单个字段描述。
type DTOField struct {
	Name               string // JSON 字段名（lower_snake_case）
	Type               string // string|integer|number|boolean|object|array
	Constraint         Constraint
	Description        string
	Fields             []DTOField // Type=object 时的嵌套字段
	Ref                string     // 非空时直接引用已注册组件 Schema
	ItemsRef           string     // Type=array 时数组元素的组件 Schema 引用
	DisallowAdditional bool       // Type=object 时是否禁止嵌套对象的未知字段（零值=允许）
}

// DTODefinition 是显式描述的资源 DTO Schema；支持 reflect 校验 Go 类型字段存在性。
// 零值默认允许未知响应字段（客户端必须忽略未知字段，新增响应字段为非破坏性扩展，
// 见 API 契约 §3.1/§7.4）；仅当显式设置 DisallowAdditional=true 时才禁止额外属性。
type DTODefinition struct {
	Name               string
	GoType             reflect.Type // 可选；提供时校验字段名与 JSON 标签一致
	Description        string
	Fields             []DTOField
	DisallowAdditional bool
}

// RegisterDTO 校验并注册一个命名 DTO Schema（重复名称或非法的 reflect 绑定返回错误）。
func (r *Registry) RegisterDTO(def DTODefinition) error {
	if r == nil {
		return fmt.Errorf("contract: nil registry")
	}
	if !schemaNamePattern.MatchString(def.Name) {
		return fmt.Errorf("contract: invalid DTO name %q", def.Name)
	}
	if def.GoType != nil {
		if def.GoType.Kind() == reflect.Pointer {
			def.GoType = def.GoType.Elem()
		}
		if def.GoType.Kind() != reflect.Struct {
			return fmt.Errorf("contract: DTO %s GoType must be a struct", def.Name)
		}
		tags := structJSONFields(def.GoType)
		for _, field := range def.Fields {
			if _, ok := tags[field.Name]; !ok {
				return fmt.Errorf("contract: DTO %s field %q missing from Go type %s", def.Name, field.Name, def.GoType.String())
			}
		}
	}
	schema, err := buildDTOFields(def.Fields, def.DisallowAdditional)
	if err != nil {
		return fmt.Errorf("contract: DTO %s: %w", def.Name, err)
	}
	if def.Description != "" {
		schema["description"] = def.Description
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.schemas[def.Name]; exists {
		return fmt.Errorf("contract: duplicate DTO schema %q", def.Name)
	}
	r.schemas[def.Name] = schema
	return nil
}

// MustRegisterDTO 注册 DTO；编程错误时 panic（fail-closed）。
func MustRegisterDTO(def DTODefinition) { Default.MustRegisterDTO(def) }

// MustRegisterDTO 注册 DTO；编程错误时 panic。
func (r *Registry) MustRegisterDTO(def DTODefinition) {
	if err := r.RegisterDTO(def); err != nil {
		panic(err)
	}
}

// SchemaOf 返回已注册命名 DTO Schema 的拷贝。
func (r *Registry) SchemaOf(name string) (Schema, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.schemas[name]
	if !ok {
		return nil, false
	}
	return cloneSchema(s), true
}

func structJSONFields(t reflect.Type) map[string]bool {
	out := map[string]bool{}
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if !f.IsExported() || f.Anonymous {
			continue
		}
		tag := strings.Split(f.Tag.Get("json"), ",")[0]
		if tag == "-" {
			continue
		}
		if tag == "" {
			tag = f.Name
		}
		out[tag] = true
	}
	return out
}

func buildDTOFields(fields []DTOField, disallowAdditional bool) (Schema, error) {
	props := make(map[string]Schema, len(fields))
	required := make([]string, 0, len(fields))
	seen := map[string]bool{}
	for _, f := range fields {
		if f.Name == "" || seen[f.Name] {
			return nil, fmt.Errorf("invalid or duplicate field %q", f.Name)
		}
		seen[f.Name] = true
		var s Schema
		switch {
		case f.Ref != "":
			s = Ref(f.Ref)
		case f.Type == "object":
			nested, err := buildDTOFields(f.Fields, f.DisallowAdditional)
			if err != nil {
				return nil, fmt.Errorf("field %s: %w", f.Name, err)
			}
			s = nested
		default:
			s = schemaForConstraint(f.Type, f.Constraint)
			if f.Type == "array" && f.ItemsRef != "" {
				s["items"] = Ref(f.ItemsRef)
			}
		}
		if f.Description != "" {
			s["description"] = f.Description
		}
		props[f.Name] = s
		if f.Constraint.Required {
			required = append(required, f.Name)
		}
	}
	out := ObjectSchema(required, props)
	out["additionalProperties"] = !disallowAdditional
	return out, nil
}

func schemaForConstraint(kind string, c Constraint) Schema {
	var s Schema
	switch kind {
	case "integer":
		s = Schema{"type": "integer"}
		if c.Minimum != nil {
			s["minimum"] = *c.Minimum
		}
		if c.Maximum != nil {
			s["maximum"] = *c.Maximum
		}
	case "number":
		s = Schema{"type": "number"}
		if c.Minimum != nil {
			s["minimum"] = *c.Minimum
		}
		if c.Maximum != nil {
			s["maximum"] = *c.Maximum
		}
	case "boolean":
		s = Schema{"type": "boolean"}
	case "array":
		s = Schema{"type": "array"}
		if c.Items != nil {
			s["items"] = schemaForConstraint(c.Items.Type, *c.Items)
		} else {
			s["items"] = Schema{}
		}
	case "object":
		s = Schema{"type": "object"}
	default:
		s = Schema{"type": "string"}
		if c.MinLength != nil {
			s["minLength"] = *c.MinLength
		}
		if c.MaxLength != nil {
			s["maxLength"] = *c.MaxLength
		}
		if c.Pattern != "" {
			s["pattern"] = c.Pattern
		}
		if c.Format != "" {
			s["format"] = c.Format
		}
		if len(c.Enum) > 0 {
			s["enum"] = c.Enum
		}
	}
	if c.Nullable {
		t := s["type"]
		if str, ok := t.(string); ok {
			s["type"] = []string{str, "null"}
		}
	}
	return s
}

func cloneSchema(s Schema) Schema {
	if s == nil {
		return nil
	}
	out := make(Schema, len(s))
	for k, v := range s {
		out[k] = v
	}
	return out
}
